{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
-- | The sortable table widget of this library: the sort-value ordering ('SortVal'), the sort state parsing
-- ('parseSorts' / 'toggleSort'), the row sorting ('sortRows'), the sort
-- link parameters and markers of the header, and the column rendering
-- (the 'Col' helpers: sort values, keys, labels and the pure 'HtmlUrl'
-- cores of their cells, rendered to HTML here with an empty URL renderer).
-- The widget itself is polymorphic over the site type, so the tests need
-- no application Foundation.
module TableSpec (spec) where

import Data.Text (Text)
import qualified Data.Text as T
import Data.Time.Calendar (fromGregorian)
import Data.Time.Clock (UTCTime (..))
import Test.Hspec
import Text.Blaze.Html.Renderer.String (renderHtml)
import Yesod.Core (HtmlUrl)

import Web.Table

-- | Render an 'HtmlUrl' to HTML with every URL rendered as the empty string
-- (the cells under test contain no links).
renderHtmlUrl :: HtmlUrl url -> String
renderHtmlUrl h = renderHtml (h (\_ _ -> ""))

-- | A tiny row type for the column tests.
data Fruit = Fruit {fruitName :: Text, fruitPieces :: Int, fruitPrice :: Maybe Double}
    deriving (Eq, Show)

apple, banana, cherry :: Fruit
apple = Fruit "apple" 3 (Just 1.5)
banana = Fruit "banana" 1 Nothing
cherry = Fruit "cherry" 20 (Just 0.25)

fruits :: [Fruit]
fruits = [banana, apple, cherry]

nameCol :: Col () Fruit
nameCol = textCol "name" "Name" fruitName

piecesCol :: Col () Fruit
piecesCol = Col "pieces" "Pieces" (VInt . fruitPieces) (cellShow . fruitPieces)

priceCol :: Col () Fruit
priceCol = optShowCol "price" "Price" fruitPrice

t0, t1, t2 :: UTCTime
t0 = UTCTime (fromGregorian 2026 1 1) 0
t1 = UTCTime (fromGregorian 2026 6 1) 0
t2 = UTCTime (fromGregorian 2027 1 1) 86400

-- | The constructor rank of a 'SortVal' (the cross-constructor ordering).
rankOf :: SortVal -> Int
rankOf v = case v of
    VText _ -> 0
    VInt _ -> 1
    VDouble _ -> 2
    VBool _ -> 3
    VOptText _ -> 4
    VOptInt _ -> 5
    VOptDouble _ -> 6
    VUtc _ -> 7

spec :: Spec
spec = describe "the sortable table widget (Web.Table)" $ do
    describe "SortVal ordering" $ do
        it "orders texts, ints, doubles, bools and times by value" $ do
            compare (VText "a") (VText "b") `shouldBe` LT
            compare (VText "b") (VText "a") `shouldBe` GT
            compare (VInt 2) (VInt 10) `shouldBe` LT
            compare (VDouble 1.5) (VDouble 2.5) `shouldBe` LT
            compare (VBool False) (VBool True) `shouldBe` LT
            compare (VUtc t0) (VUtc t2) `shouldBe` LT
            compare (VUtc t1) (VUtc t1) `shouldBe` EQ
        it "orders the optional constructors with Nothing below Just" $ do
            compare (VOptText Nothing) (VOptText (Just "a")) `shouldBe` LT
            compare (VOptInt (Just 1)) (VOptInt (Just 2)) `shouldBe` LT
            compare (VOptDouble (Just 0.5)) (VOptDouble Nothing) `shouldBe` GT
        it "never compares equal across constructors, ordered by constructor rank" $ do
            let vals = [VText "z", VInt 99, VDouble 99, VBool True, VOptText (Just "z"), VOptInt (Just 9), VOptDouble (Just 9), VUtc t2]
            map rankOf vals `shouldBe` [0 .. 7]
            (VText "z" == VInt 99) `shouldBe` False
            compare (VBool True) (VUtc t0) `shouldBe` LT

    describe "dirText" $ do
        it "asc/desc" $ do
            dirText SortAsc `shouldBe` "asc"
            dirText SortDesc `shouldBe` "desc"

    describe "parseSorts" $ do
        it "a single sort param without dir is ascending" $
            parseSorts [("sort", "name")] `shouldBe` [("name", SortAsc)]
        it "a single sort param with dir=desc is descending" $
            parseSorts [("sort", "name"), ("dir", "desc")] `shouldBe` [("name", SortDesc)]
        it "pairs the repeated sort/dir params by position, missing dirs ascending" $
            parseSorts [("sort", "career"), ("sort", "name"), ("dir", "desc")]
                `shouldBe` [("career", SortDesc), ("name", SortAsc)]
        it "ignores the other query parameters (the filters)" $
            parseSorts [("q", "x"), ("sort", "n"), ("dir", "desc"), ("page", "2")]
                `shouldBe` [("n", SortDesc)]
        it "no sort param means no sort state" $
            parseSorts [("q", "x")] `shouldBe` ([] :: [(Text, SortDir)])
        it "only the exact value desc means descending" $
            parseSorts [("sort", "n"), ("dir", "DESC"), ("sort", "m"), ("dir", "descending")]
                `shouldBe` [("n", SortAsc), ("m", SortAsc)]

    describe "toggleSort" $ do
        it "appends a new column as ascending" $
            toggleSort "name" [("career", SortDesc)] `shouldBe` [("career", SortDesc), ("name", SortAsc)]
        it "toggles an already sorted column in place, keeping its position" $ do
            toggleSort "career" [("career", SortAsc), ("name", SortDesc)]
                `shouldBe` [("career", SortDesc), ("name", SortDesc)]
            toggleSort "career" [("career", SortDesc), ("name", SortDesc)]
                `shouldBe` [("career", SortAsc), ("name", SortDesc)]
        it "a fresh state starts with the clicked column ascending" $
            toggleSort "name" [] `shouldBe` [("name", SortAsc)]

    describe "sortRows" $ do
        let cols = [nameCol, piecesCol]
        it "sorts ascending by the requested column" $
            map fruitName (sortRows cols [("name", SortAsc)] fruits)
                `shouldBe` ["apple", "banana", "cherry"]
        it "sorts descending by the requested column" $
            map fruitName (sortRows cols [("name", SortDesc)] fruits)
                `shouldBe` ["cherry", "banana", "apple"]
        it "sorts numerically when the column value is numeric" $
            map fruitPieces (sortRows cols [("pieces", SortAsc)] fruits)
                `shouldBe` [1, 3, 20]
        it "uses the next sort pair as tie-break, keeping the page order as final tie-break" $ do
            let rows = [Fruit "b" 1 Nothing, Fruit "a" 1 Nothing, Fruit "c" 0 Nothing]
            map fruitName (sortRows cols [("pieces", SortAsc), ("name", SortDesc)] rows)
                `shouldBe` ["c", "b", "a"]
        it "skips unknown sort keys and keeps the page order when nothing matches" $ do
            map fruitName (sortRows cols [("nope", SortAsc)] fruits) `shouldBe` ["banana", "apple", "cherry"]
            map fruitName (sortRows cols [] fruits) `shouldBe` ["banana", "apple", "cherry"]
        it "never sorts by a column with an empty key" $
            map fruitName (sortRows [Col "" "X" (const (VInt 0)) (cellText . fruitName), nameCol] [("", SortAsc)] fruits)
                `shouldBe` ["banana", "apple", "cherry"]

    describe "the column helpers" $ do
        it "textCol takes key, label and the text sort value of the field" $ do
            colKey nameCol `shouldBe` "name"
            colLabel nameCol `shouldBe` "Name"
            colSort nameCol apple `shouldBe` VText "apple"
        it "showCol sorts by the text rendering of the Show value" $ do
            colSort (showCol "n" "N" fruitPieces :: Col () Fruit) banana `shouldBe` VText "1"
            colSort (showCol "n" "N" fruitPieces :: Col () Fruit) cherry `shouldBe` VText "20"
        it "optShowCol sorts Nothing as VInt 0, after the VText values (constructor rank)" $ do
            colSort priceCol banana `shouldBe` VInt 0
            colSort priceCol apple `shouldBe` VText "1.5"
            compare (colSort priceCol banana) (colSort priceCol apple) `shouldBe` GT
        it "mapCol reuses key, label and sort value of the inner column at the outer row" $ do
            let outer = (42 :: Int, apple)
                c = mapCol snd nameCol :: Col () (Int, Fruit)
            colKey c `shouldBe` colKey nameCol
            colLabel c `shouldBe` colLabel nameCol
            colSort c outer `shouldBe` colSort nameCol apple

    describe "column rendering (the pure cell HTML)" $ do
        it "cellTextHtml renders the plain text" $
            renderHtmlUrl (cellTextHtml "hello") `shouldBe` "hello"
        it "cellTextHtml escapes HTML in the text" $
            renderHtmlUrl (cellTextHtml "<b>&") `shouldBe` "&lt;b&gt;&amp;"
        it "cellShowHtml renders the Show value" $ do
            renderHtmlUrl (cellShowHtml (42 :: Int)) `shouldBe` "42"
            renderHtmlUrl (cellShowHtml (Just ("x" :: Text))) `shouldBe` "Just &quot;x&quot;"
        it "optCellHtml renders the value, or '-' when Nothing" $ do
            renderHtmlUrl (optCellHtml (Just 1.5 :: Maybe Double)) `shouldBe` "1.5"
            renderHtmlUrl (optCellHtml (Nothing :: Maybe Double)) `shouldBe` "-"
        it "the cell of textCol/showCol is the field rendered through cellText/cellShow" $ do
            renderHtmlUrl (cellTextHtml (fruitName cherry)) `shouldBe` "cherry"
            renderHtmlUrl (cellShowHtml (fruitPieces apple)) `shouldBe` "3"

    describe "the sort link parameters (sortLinkParams)" $ do
        it "preserves the other query parameters and appends the toggled sort state" $
            sortLinkParams [("q", "x"), ("page", "2")] [("career", SortDesc)] "name"
                `shouldBe` [("q", "x"), ("page", "2"), ("sort", "career"), ("dir", "desc"), ("sort", "name"), ("dir", "asc")]
        it "toggles the clicked column instead of appending it" $
            sortLinkParams [] [("name", SortAsc)] "name"
                `shouldBe` [("sort", "name"), ("dir", "desc")]
        it "an empty state yields just the clicked column ascending" $
            sortLinkParams [("q", "x")] [] "name"
                `shouldBe` [("q", "x"), ("sort", "name"), ("dir", "asc")]

    describe "the sorted column marker (sortMarker)" $ do
        it "is empty for an unsorted column" $
            sortMarker [("name", SortAsc)] "pieces" `shouldBe` ""
        it "is the direction arrow for a single sorted column" $ do
            sortMarker [("name", SortAsc)] "name" `shouldBe` " ↑"
            sortMarker [("name", SortDesc)] "name" `shouldBe` " ↓"
        it "prefixes the 1-based position when several columns are sorted" $ do
            sortMarker [("career", SortDesc), ("name", SortAsc)] "name" `shouldBe` "2 ↑"
            sortMarker [("career", SortDesc), ("name", SortAsc)] "career" `shouldBe` "1 ↓"

    describe "the optional column tooltip (ColTip / colTooltip / withColTooltip)" $ do
        it "the plain Col constructor and the helpers carry no tooltip" $ do
            colTooltip nameCol `shouldBe` Nothing
            colTooltip piecesCol `shouldBe` Nothing
            colTooltip priceCol `shouldBe` Nothing
            colTooltip (showCol "n" "N" fruitPieces :: Col () Fruit) `shouldBe` Nothing
        it "ColTip carries the tooltip and keeps key, label, sort and cell" $ do
            let c = ColTip "pieces" "Pieces" (VInt . fruitPieces) (cellShow . fruitPieces) (Just "how many")
                    :: Col () Fruit
            colTooltip c `shouldBe` Just "how many"
            colKey c `shouldBe` "pieces"
            colLabel c `shouldBe` "Pieces"
            colSort c apple `shouldBe` VInt 3
        it "withColTooltip sets the tooltip on a column, preserving key, label and sort" $ do
            let c = withColTooltip (Just "tip") nameCol :: Col () Fruit
            colTooltip c `shouldBe` Just "tip"
            colKey c `shouldBe` colKey nameCol
            colLabel c `shouldBe` colLabel nameCol
            colSort c apple `shouldBe` colSort nameCol apple
        it "withColTooltip Nothing keeps the Nothing semantics (no tooltip)" $ do
            let c = withColTooltip Nothing (withColTooltip (Just "tip") nameCol) :: Col () Fruit
            colTooltip c `shouldBe` Nothing
            colKey c `shouldBe` colKey nameCol
            colLabel c `shouldBe` colLabel nameCol
        it "mapCol preserves the tooltip of the inner column" $ do
            let inner = withColTooltip (Just "tip") nameCol :: Col () Fruit
            colTooltip (mapCol snd inner :: Col () (Int, Fruit)) `shouldBe` Just "tip"
            colTooltip (mapCol snd nameCol :: Col () (Int, Fruit)) `shouldBe` Nothing

    describe "the header cell rendering (thLabelHtml / thSortHtml)" $ do
        it "a plain header cell without tooltip renders only the label (byte-identical to before)" $
            renderHtmlUrl (thLabelHtml Nothing "Name") `shouldBe` "<th>Name</th>\n"
        it "a plain header cell with a tooltip renders title= on the th" $
            renderHtmlUrl (thLabelHtml (Just "tip") "Name") `shouldBe` "<th title=\"tip\">Name</th>\n"
        it "the tooltip text is HTML-escaped in the title attribute" $
            renderHtmlUrl (thLabelHtml (Just "ho\"ver <&>") "Name")
                `shouldBe` "<th title=\"ho&quot;ver &lt;&amp;&gt;\">Name</th>\n"
        it "a sortable header without tooltip renders byte-identical to before" $
            renderHtmlUrl (thSortHtml Nothing "/r" "Name")
                `shouldBe` "<th><a href=\"/r\">Name</a>\n</th>\n"
        it "a sortable header with a tooltip puts title= on the th, around the sort link" $
            renderHtmlUrl (thSortHtml (Just "tip") "/r" "Name")
                `shouldBe` "<th title=\"tip\"><a href=\"/r\">Name</a>\n</th>\n"

    describe "the optional per-row data attributes (ColTipData / colDataAttrsOf / withColDataAttrs)" $ do
        it "the plain Col and ColTip constructors carry the constant empty attribute list" $ do
            colDataAttrsOf nameCol apple `shouldBe` []
            colDataAttrsOf (withColTooltip (Just "tip") nameCol) apple `shouldBe` []
        it "withColDataAttrs sets the per-row attributes, preserving key, label, sort, cell and tooltip" $ do
            let c = withColDataAttrs (\f -> [("data-report", fruitName f), ("data-value", T.pack (show (fruitPieces f)))]) (withColTooltip (Just "tip") nameCol) :: Col () Fruit
            colDataAttrsOf c apple `shouldBe` [("data-report", "apple"), ("data-value", "3")]
            colDataAttrsOf c banana `shouldBe` [("data-report", "banana"), ("data-value", "1")]
            colKey c `shouldBe` "name"
            colLabel c `shouldBe` "Name"
            colSort c apple `shouldBe` colSort nameCol apple
            colTooltip c `shouldBe` Just "tip"
        it "withColDataAttrs on a plain Col keeps the Nothing tooltip" $ do
            let c = withColDataAttrs (const [("data-x", "1")]) nameCol :: Col () Fruit
            colTooltip c `shouldBe` Nothing
            colDataAttrsOf c cherry `shouldBe` [("data-x", "1")]
        it "withColTooltip preserves the data attributes (and Nothing strips the tooltip but keeps the attrs)" $ do
            let c0 = withColDataAttrs (\f -> [("data-r", fruitName f)]) nameCol :: Col () Fruit
                c1 = withColTooltip (Just "t") c0
            colTooltip c1 `shouldBe` Just "t"
            colDataAttrsOf c1 apple `shouldBe` [("data-r", "apple")]
            let c2 = withColTooltip Nothing c1
            colTooltip c2 `shouldBe` Nothing
            colDataAttrsOf c2 apple `shouldBe` [("data-r", "apple")]
        it "withColTooltip Nothing on an attr-free column still gives back a plain Col" $ do
            let c = withColTooltip Nothing (withColTooltip (Just "t") nameCol) :: Col () Fruit
            colTooltip c `shouldBe` Nothing
            colDataAttrsOf c apple `shouldBe` []
        it "mapCol preserves both the tooltip and the data attributes of the inner column" $ do
            let inner = withColDataAttrs (\f -> [("data-r", fruitName f)]) (withColTooltip (Just "tip") nameCol) :: Col () Fruit
                outer = mapCol snd inner :: Col () (Int, Fruit)
            colTooltip outer `shouldBe` Just "tip"
            colDataAttrsOf outer (0, apple) `shouldBe` [("data-r", "apple")]
        it "tdOpenTag renders a plain <td> for the empty list and data-* attributes otherwise, values escaped" $ do
            tdOpenTag [] `shouldBe` "<td>"
            tdOpenTag [("data-report", "saldo_cassa"), ("data-value", "-400")]
                `shouldBe` "<td data-report=\"saldo_cassa\" data-value=\"-400\">"
            tdOpenTag [("data-note", "a\"b<c>&")] `shouldBe` "<td data-note=\"a&quot;b&lt;c&gt;&amp;\">"
        it "tdCellHtml wraps the cell body in the td with the data attributes (empty = plain td)" $ do
            renderHtmlUrl (tdCellHtml [] (cellTextHtml "hi"))
                `shouldBe` "<td>hi</td>"
            renderHtmlUrl (tdCellHtml [("data-report", "margine"), ("data-value", "0")] (cellTextHtml "x"))
                `shouldBe` "<td data-report=\"margine\" data-value=\"0\">x</td>"

