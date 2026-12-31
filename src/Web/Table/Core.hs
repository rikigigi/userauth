{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE QuasiQuotes #-}
-- The additive 'ColTip' \/ 'ColTipData' variants add the 'colTip' \/
-- 'colDataAttrs' record fields on top of the plain 'Col' constructor, so
-- those two fields are partial by design (the constructor arities are part
-- of the exported interface and pinned by the apps' call sites). They are
-- never used as raw selectors - the total accessors 'colTooltip' \/
-- 'colDataAttrsOf' below are used instead - so -Wpartial-fields is silenced
-- for this module only.
--
-- Review finding (two-axis review of zw/integration, fixed on
-- zw/review-fixes): a proper warning-free fix is impossible WITHOUT an
-- interface change, so plan.md policy 4 carries a narrow documented
-- exception for exactly this module (policy 1 takes precedence). The pins,
-- verified by grepping the whole branch: the apps construct 'Col' both
-- positionally (4 args) and with record syntax on all four base fields
-- ('colKey' \/ 'colLabel' \/ 'colSort' \/ 'colCell', ~15 sites) and use those
-- four selectors, and the userauth tests construct 'ColTip' positionally
-- (5 args). -Wpartial-fields fires at the field DECLARATION (not only at
-- selector uses), and a field is total only if every constructor carries
-- it, so the only warning-free real-data shape would be a single 6-field
-- constructor - which changes the pinned arities. GHC 9.12.4 does not
-- support record syntax in pattern synonyms (verified: parse error), so
-- pattern synonyms cannot preserve the record-syntax 'Col { ... }' call
-- sites either.
{-# OPTIONS_GHC -Wno-partial-fields #-}
-- | The core of the sortable table widget, lifted from a host app's table
-- handlers so any Yesod application can reuse it: the sortable
-- value of one cell ('SortVal'), the sort state (the repeated @sort@ \/
-- @dir@ query parameters, 'SortDir'), the column descriptions ('Col')
-- and the pure helpers (parsing the sort state, sorting the rows,
-- toggling a column).
--
-- Everything is polymorphic over the Yesod site type (@site@), so this
-- module does not depend on any application's @Foundation@: handlers are
-- @'HandlerFor' site@ and widgets @'WidgetFor' site ()@.
module Web.Table.Core
    ( SortVal (..)
    , SortDir (..)
    , dirText
    , Col (..)
    , colTooltip
    , colDataAttrsOf
    , withColTooltip
    , withColDataAttrs
    , cellTextHtml
    , cellShowHtml
    , optCellHtml
    , cellText
    , cellShow
    , textCol
    , showCol
    , optShowCol
    , mapCol
    , parseSorts
    , readSorts
    , sortRows
    , toggleSort
    ) where

import Data.List (sortBy)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Time.Clock (UTCTime)
import Yesod.Core
    ( HandlerFor
    , HtmlUrl
    , Route
    , WidgetFor
    , getRequest
    , hamlet
    , reqGetParams
    , toWidget
    )

ts :: Show a => a -> Text
ts = T.pack . show

-- | The sortable value of one cell. Columns have homogeneous types, so the
-- cross-constructor cases of the 'Ord' instance only order the constructors
-- themselves (defensive; they do not occur).
data SortVal
    = VText Text
    | VInt Int
    | VDouble Double
    | VBool Bool
    | VOptText (Maybe Text)
    | VOptInt (Maybe Int)
    | VOptDouble (Maybe Double)
    | VUtc UTCTime
    deriving (Eq, Show)

instance Ord SortVal where
    compare a b = case (a, b) of
        (VText x, VText y) -> compare x y
        (VInt x, VInt y) -> compare x y
        (VDouble x, VDouble y) -> compare x y
        (VBool x, VBool y) -> compare x y
        (VOptText x, VOptText y) -> compare x y
        (VOptInt x, VOptInt y) -> compare x y
        (VOptDouble x, VOptDouble y) -> compare x y
        (VUtc x, VUtc y) -> compare x y
        _ -> compare (rank a) (rank b)
      where
        rank v = case v of
            VText _ -> 0 :: Int
            VInt _ -> 1
            VDouble _ -> 2
            VBool _ -> 3
            VOptText _ -> 4
            VOptInt _ -> 5
            VOptDouble _ -> 6
            VUtc _ -> 7

-- | One column of a table: the query-argument name / sort key (empty =
-- plain, unsortable column), the header label, the sortable value of a row
-- and the rendering of the cell. The site type is a parameter so the
-- widget stays reusable by any application.
--
-- The plain 'Col' constructor carries no header tooltip and no cell data
-- attributes; the additive 'ColTip' variant adds an optional header tooltip
-- ('colTip'), rendered as a @title@ attribute on the column header cell
-- only when 'Just' (see "Web.Table.Render"); the additive 'ColTipData'
-- variant carries BOTH the optional header tooltip and the optional
-- per-row data attributes ('colDataAttrs', a @row -> [(Text, Text)]@ of
-- attribute name \/ value pairs rendered as attributes on the cell's @<td>@
-- when the list is non-empty). All existing @Col key label sort cell@
-- constructions keep compiling unchanged and have the 'Nothing' \/ empty
-- semantics.
data Col site row
    = Col
        { colKey :: Text
        , colLabel :: Text
        , colSort :: row -> SortVal
        , colCell :: row -> WidgetFor site ()
        }
    | ColTip
        { colKey :: Text
        , colLabel :: Text
        , colSort :: row -> SortVal
        , colCell :: row -> WidgetFor site ()
        , colTip :: Maybe Text
        }
    | ColTipData
        { colKey :: Text
        , colLabel :: Text
        , colSort :: row -> SortVal
        , colCell :: row -> WidgetFor site ()
        , colTip :: Maybe Text
        , colDataAttrs :: row -> [(Text, Text)]
        }

-- | The optional tooltip of a column header: 'Nothing' for the plain
-- 'Col' constructor, the 'colTip' value of a 'ColTip' \/ 'ColTipData'.
colTooltip :: Col site row -> Maybe Text
colTooltip (ColTip _ _ _ _ tip) = tip
colTooltip (ColTipData _ _ _ _ tip _) = tip
colTooltip Col {} = Nothing

-- | The optional per-row data attributes of the column's cells: the
-- constant empty list for the plain 'Col' \/ 'ColTip' constructors, the
-- 'colDataAttrs' function of a 'ColTipData'. Rendered as attributes on the
-- @<td>@ (see "Web.Table.Render"); the widget itself stays agnostic of
-- what the attributes describe.
colDataAttrsOf :: Col site row -> row -> [(Text, Text)]
colDataAttrsOf (ColTipData _ _ _ _ _ f) = f
colDataAttrsOf _ = const []

-- | Set the tooltip of a column: 'Nothing' gives back a plain 'Col' (no
-- @title@ attribute on the header) when the column also carries no data
-- attributes, else a 'ColTipData' with a 'Nothing' tooltip. Key, label,
-- sort value, cell and data attributes are preserved.
withColTooltip :: Maybe Text -> Col site row -> Col site row
withColTooltip tip c = case c of
    ColTipData {} -> ColTipData (colKey c) (colLabel c) (colSort c) (colCell c) tip (colDataAttrsOf c)
    _ | Nothing <- tip -> Col (colKey c) (colLabel c) (colSort c) (colCell c)
      | otherwise -> ColTip (colKey c) (colLabel c) (colSort c) (colCell c) tip

-- | Set the per-row data attributes of a column's cells: key, label, sort
-- value, cell and tooltip are preserved.
withColDataAttrs :: (row -> [(Text, Text)]) -> Col site row -> Col site row
withColDataAttrs f c =
    ColTipData (colKey c) (colLabel c) (colSort c) (colCell c) (colTooltip c) f

-- | The pure HTML of a plain-text cell, as an 'HtmlUrl' (render it with any
-- URL renderer). This is the core of 'cellText', which embeds the same
-- HTML in a widget with 'toWidget'.
cellTextHtml :: Text -> HtmlUrl (Route site)
cellTextHtml t = [hamlet|#{t}|]

-- | A plain-text cell.
cellText :: Text -> WidgetFor site ()
cellText = toWidget . cellTextHtml

-- | The pure HTML of a cell showing a 'Show' value: the core of 'cellShow'.
cellShowHtml :: Show a => a -> HtmlUrl (Route site)
cellShowHtml = cellTextHtml . ts

-- | A cell showing a 'Show' value.
cellShow :: Show a => a -> WidgetFor site ()
cellShow = toWidget . cellShowHtml

-- | The pure HTML of a Maybe cell: the 'Show' rendering of the value, or
-- "-" when Nothing (the cell of 'optShowCol').
optCellHtml :: Show a => Maybe a -> HtmlUrl (Route site)
optCellHtml = maybe (cellTextHtml "-") cellShowHtml

-- | A column of plain text, sorted as text.
textCol :: Text -> Text -> (row -> Text) -> Col site row
textCol key label f = Col key label (VText . f) (cellText . f)

-- | A column of a 'Show' value, sorted as its text rendering (numbers of
-- unknown size sort lexically; use 'Col' directly when the numeric order
-- matters).
showCol :: Show a => Text -> Text -> (row -> a) -> Col site row
showCol key label f = Col key label (VText . ts . f) (cellShow . f)

-- | A column of a Maybe value, sorted by the value ('-' when Nothing).
optShowCol :: Show a => Text -> Text -> (row -> Maybe a) -> Col site row
optShowCol key label f =
    Col
        { colKey = key
        , colLabel = label
        , colSort = maybe (VInt 0) VText . (fmap ts . f)
        , colCell = toWidget . optCellHtml . f
        }

data SortDir = SortAsc | SortDesc deriving (Eq, Show)

dirText :: SortDir -> Text
dirText SortAsc = "asc"
dirText SortDesc = "desc"

-- | The current sort state from the repeated @sort@ \/ @dir@ query
-- parameters, paired by position: @?sort=career&sort=name&dir=desc@ sorts
-- by career descending first, then by name ascending (a missing direction
-- is ascending). The keys are validated against the columns at sorting
-- time. A plain single @?sort=k&dir=desc@ is the one-pair case.
parseSorts :: [(Text, Text)] -> [(Text, SortDir)]
parseSorts params =
    let vals k = [v | (k', v) <- params, k' == k]
        ks = vals "sort"
        dirs = map (\d -> if d == "desc" then SortDesc else SortAsc) (vals "dir")
    in zip ks (dirs ++ repeat SortAsc)

-- | 'parseSorts' over the GET parameters of the current request.
readSorts :: HandlerFor site [(Text, SortDir)]
readSorts = parseSorts . reqGetParams <$> getRequest

-- | The rows sorted by the requested columns, in order: the first pair
-- is the primary key, the next ones the tie-breaks, and the stable
-- 'sortBy' keeps the page's own order as the final tie-break. Unknown
-- sort keys are skipped; when no key matches, the rows keep the order
-- the page produced them.
sortRows :: [Col site row] -> [(Text, SortDir)] -> [row] -> [row]
sortRows cols sortReq rows =
    foldr step rows selected
  where
    byKey = [(colKey c, c) | c <- cols, not (T.null (colKey c))]
    selected = [(c, d) | (k, d) <- sortReq, Just c <- [lookup k byKey]]
    step (c, d) rs =
        let cmpF a b = compare (colSort c a) (colSort c b)
        in sortBy (if d == SortDesc then \a b -> invert (cmpF a b) else cmpF) rs
    invert EQ = EQ
    invert LT = GT
    invert GT = LT

-- | The sort state after a click on the column @k@: a column not in the
-- state is APPENDED (so clicking "career" and then "name" sorts by
-- career first and by name second), a column already in the state keeps
-- its position and toggles its direction.
toggleSort :: Text -> [(Text, SortDir)] -> [(Text, SortDir)]
toggleSort k st = case lookup k st of
    Nothing -> st ++ [(k, SortAsc)]
    Just _ ->
        [ (k', if k' == k then invertDir d else d)
        | (k', d) <- st
        ]
  where
    invertDir SortAsc = SortDesc
    invertDir SortDesc = SortAsc

-- | A column of a nested field: reuse a column of the inner row type at
-- the outer one (e.g. the shared match columns inside a row that also
-- carries the score breakdown). The tooltip and the data attributes are
-- preserved.
mapCol :: (r -> s) -> Col site s -> Col site r
mapCol f c =
    withColDataAttrs (\r -> colDataAttrsOf c (f r)) $
        withColTooltip (colTooltip c) $
            Col (colKey c) (colLabel c) (colSort c . f) (colCell c . f)
