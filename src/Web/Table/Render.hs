{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE QuasiQuotes #-}
-- | The rendering half of the sortable table widget: the table itself
-- (header with the sort links + sorted rows) and the hidden inputs that
-- preserve the sort state across the GET filter forms. The request
-- dependent parts (current route, GET parameters, sort state) are read
-- from the handler and everything else is computed by the pure helpers
-- 'sortLinkParams' and 'sortMarker', so the link/marker logic is unit
-- testable without a running site.
--
-- Like "Web.Table.Core", everything is polymorphic over the Yesod site
-- type: no application-specific routes or handlers live here.
module Web.Table.Render
    ( tableWidget
    , tableWidgetRowClass
    , hiddenSortParams
    , sortLinkParams
    , sortMarker
    , thLabelHtml
    , thSortHtml
    , tdCellHtml
    , tdOpenTag
    , escAttrVal
    ) where

import Data.Text (Text)
import qualified Data.Text as T
import Yesod.Core
    ( HtmlUrl
    , Route
    , WidgetFor
    , getCurrentRoute
    , getRequest
    , getUrlRenderParams
    , hamlet
    , handlerToWidget
    , preEscapedToMarkup
    , reqGetParams
    , whamlet
    )

import Web.Table.Core

ts :: Show a => a -> Text
ts = T.pack . show

-- | The query parameters of the sort link of the column @k@: every other
-- query parameter (the filters) is preserved, then the whole sort state
-- after 'toggleSort' (the clicked column appended or toggled), as
-- repeated @sort@\/@dir@ pairs.
sortLinkParams :: [(Text, Text)] -> [(Text, SortDir)] -> Text -> [(Text, Text)]
sortLinkParams others sortState k =
    others ++ concat [[("sort", k'), ("dir", dirText d)] | (k', d) <- toggleSort k sortState]

-- | The marker of a sorted column: its direction arrow, with the 1-based
-- position when several columns are sorted.
sortMarker :: [(Text, SortDir)] -> Text -> Text
sortMarker sortState k = case lookup k (zip (map fst sortState) [1 :: Int ..]) of
    Nothing -> ""
    Just pos ->
        (if length sortState > 1 then ts pos else "")
            <> (case lookup k sortState of
                    Just SortAsc -> " ↑"
                    Just SortDesc -> " ↓"
                    Nothing -> "")

-- | The ONE shared header-cell template, parameterized by the optional
-- column tooltip: the @title=@ attribute is rendered only for a 'Just'
-- tooltip, and the cell body is interpolated after the @th@ open tag.
-- 'thLabelHtml' (the plain cell) and 'thSortHtml' (the sort-link cell) are
-- both this template applied to their body - the 'Nothing' case renders
-- byte-identical to a bare @<th>@ (no attribute).
thCellHtml :: Maybe Text -> HtmlUrl (Route site) -> HtmlUrl (Route site)
thCellHtml mtip body = case mtip of
    Nothing -> [hamlet|<th>^{body}|]
    Just tip -> [hamlet|<th title=#{tip}>^{body}|]

-- | The pure HTML of a plain header cell (an unsortable column, or no
-- current route): the label, with the column tooltip as a @title@ attribute
-- on the @th@ when 'Just'. This is the core of the non-sortable branch of
-- the header of 'tableWidgetRowClass', factored out so the rendering is
-- unit testable like the cell helpers of "Web.Table.Core".
thLabelHtml :: Maybe Text -> Text -> HtmlUrl (Route site)
thLabelHtml mtip label = thCellHtml mtip [hamlet|#{label}|]

-- | The pure HTML of a sortable header cell: the @th@ (with the column
-- tooltip as a @title@ attribute when 'Just', via the shared 'thCellHtml')
-- around the sort link of the column. The core of the sortable branch of
-- the header of 'tableWidgetRowClass'.
thSortHtml :: Maybe Text -> Text -> Text -> HtmlUrl (Route site)
thSortHtml mtip url labelMarker = thCellHtml mtip [hamlet|
    <a href="#{url}">
        #{labelMarker}
|]

-- | Escape a text for use inside a double-quoted HTML attribute value.
escAttrVal :: Text -> Text
escAttrVal = T.concatMap $ \c -> case c of
    '&' -> "&amp;"
    '"' -> "&quot;"
    '<' -> "&lt;"
    '>' -> "&gt;"
    _ -> T.singleton c

-- | The opening tag of a body cell: a plain @<td>@ when the column carries
-- no data attributes for the row, else @<td attr="value" ...>@ with every
-- (name, value) pair of the list rendered as an attribute (names are
-- caller-supplied, e.g. @data-report@; values are escaped). Pure, so the
-- attribute rendering is unit testable.
tdOpenTag :: [(Text, Text)] -> Text
tdOpenTag attrs =
    "<td" <> T.concat [ " " <> k <> "=\"" <> escAttrVal v <> "\"" | (k, v) <- attrs ] <> ">"

-- | The pure HTML of one body cell: the @<td>@ (with the column's optional
-- data attributes of this row, via 'tdOpenTag') around the cell body. The
-- empty-attributes case renders a byte-identical plain @<td>@.
tdCellHtml :: [(Text, Text)] -> HtmlUrl (Route site) -> HtmlUrl (Route site)
tdCellHtml attrs body renderUrl =
    preEscapedToMarkup (tdOpenTag attrs :: Text) <> body renderUrl <> preEscapedToMarkup ("</td>" :: Text)

-- | The widget-level cell: 'tdCellHtml' around a 'WidgetFor' cell.
tdCellW :: [(Text, Text)] -> WidgetFor site () -> WidgetFor site ()
tdCellW attrs cell = [whamlet|^{openTag}^{cell}^{closeTag}|]
  where
    openTag = preEscapedToMarkup (tdOpenTag attrs :: Text)
    closeTag = preEscapedToMarkup ("</td>" :: Text)

-- | The table itself: the header with the sort links (which preserve every
-- other query parameter, so the filters and the rest of the sort state
-- survive sorting) and the sorted rows. Reads the repeated @sort@ \/ @dir@
-- pairs and the current route from the request. Every body cell carries
-- the column's optional per-row data attributes on its @<td>@.
tableWidget :: [Col site row] -> [row] -> WidgetFor site ()
tableWidget = tableWidgetRowClass (const "")

-- | 'tableWidget' with the CSS class of each row (empty string = no
-- class): e.g. a red background on the rows that need attention.
tableWidgetRowClass :: (row -> Text) -> [Col site row] -> [row] -> WidgetFor site ()
tableWidgetRowClass rowCls cols rows = do
    sortState <- handlerToWidget readSorts
    mroute <- handlerToWidget getCurrentRoute
    params <- handlerToWidget (reqGetParams <$> getRequest)
    render <- handlerToWidget getUrlRenderParams
    let others :: [(Text, Text)]
        others = [(k, v) | (k, v) <- params, k /= "sort", k /= "dir"]
        sorted = sortRows cols sortState rows
        sortUrl rt k = render rt (sortLinkParams others sortState k)
        marker = sortMarker sortState
        header c
            | T.null (colKey c) = thLabelHtml (colTooltip c) (colLabel c)
            | otherwise = case mroute of
                Nothing -> thLabelHtml (colTooltip c) (colLabel c)
                Just rt ->
                    thSortHtml (colTooltip c) (sortUrl rt (colKey c))
                        (colLabel c <> marker (colKey c))
    [whamlet|
        <table .table .table-sm .data-table>
            <tr>
                $forall c <- cols
                    ^{header c}
            $forall r <- sorted
                <tr :not (T.null (rowCls r)):.#{rowCls r}>
                    $forall c <- cols
                        ^{tdCellW (colDataAttrsOf c r) (colCell c r)}
    |]

-- | The hidden inputs that preserve the current multi-column sort state
-- across the GET filter forms of a page (a filter submission does not
-- reset the order).
hiddenSortParams :: WidgetFor site ()
hiddenSortParams = do
    sortState <- handlerToWidget readSorts
    [whamlet|
        $forall (k, d) <- sortState
            <input type=hidden name=sort value=#{k}>
            <input type=hidden name=dir value=#{dirText d}>
    |]
