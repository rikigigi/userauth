{-# LANGUAGE OverloadedStrings #-}
-- | The shared date-range form inputs of "Userauth.Web.Widgets": the
-- pure hamlet cores are rendered here and asserted on, so
-- the markup contract (input names, preset selects, data-date attributes)
-- is pinned without a running site.
module WebWidgetsSpec (spec) where

import Data.Maybe (isNothing)
import Data.Text (Text)
import Test.Hspec
import Text.Blaze.Html.Renderer.String (renderHtml)
import Yesod.Form (FieldSettings (..))

import Userauth.Web.Widgets (dateRangeInputsH, multiSelectSettings, presetSelectH)

-- (param value, concrete yyyy-mm-dd date, label), as the applications
-- resolve their presets against today
opts :: [(Text, Text, Text)]
opts =
    [ ("today", "2026-03-05", "Today")
    , ("next-week", "2026-03-12", "Next week")
    ]

spec :: Spec
spec = describe "the date-range form inputs (Userauth.Web.Widgets)" $ do
    describe "presetSelectH" $ do
        it "renders the select with one option per preset, carrying its date" $ do
            let html = renderHtml (presetSelectH "frompreset" opts)
            html `shouldContain` "<select class=\"form-select\" name=\"frompreset\""
            html `shouldContain` "<option value=\"\">preset</option>"
            html `shouldContain` "<option value=\"today\" data-date=\"2026-03-05\">Today</option>"
            html `shouldContain` "<option value=\"next-week\" data-date=\"2026-03-12\">Next week</option>"
        it "fills the previous date input client-side" $
            renderHtml (presetSelectH "p" opts)
                `shouldContain` "this.previousElementSibling.value=this.options[this.selectedIndex].dataset.date"
    describe "dateRangeInputsH" $ do
        it "renders the from/to date inputs with their current values and presets" $ do
            let html = renderHtml (dateRangeInputsH opts (Just "2026-03-01") (Just "2026-03-31"))
            html `shouldContain` "type=date name=from value=2026-03-01"
            html `shouldContain` "type=date name=to value=2026-03-31"
            html `shouldContain` "name=\"frompreset\""
            html `shouldContain` "name=\"topreset\""
            html `shouldContain` "data-date=\"2026-03-12\""
        it "renders empty values when no range is set" $ do
            let html = renderHtml (dateRangeInputsH opts Nothing Nothing)
            html `shouldContain` "type=date name=from value=>"
            html `shouldContain` "type=date name=to value=>"
    describe "multiSelectSettings" $
        it "carries the shared visible-rows size attribute and no id/name override" $ do
            let fs = multiSelectSettings "Roles" :: FieldSettings ()
            fsAttrs fs `shouldBe` [("size", "20")]
            fsId fs `shouldBe` Nothing
            fsName fs `shouldBe` Nothing
            isNothing (fsTooltip fs) `shouldBe` True
