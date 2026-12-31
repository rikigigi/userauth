{-# LANGUAGE OverloadedStrings #-}
-- | The pure helpers of "Userauth.Web.Audit": the JSON
-- rendering of the stored before/after snapshots ('jsonText') and the
-- server-side resolution of the audit page's date-range filter params
-- ('resolveDayParams', the fallback of the client-side preset fill of
-- "Userauth.Web.Widgets"). Both are pure, so they are pinned here
-- without a running site.
module WebAuditSpec (spec) where

import Data.Text (Text)
import qualified Data.Aeson as A
import Test.Hspec

import Userauth.Web.Audit (jsonText, resolveDayParams)

-- (param value, concrete yyyy-mm-dd day, label), as the applications
-- resolve their day presets against today ('uaDayPresetOptions')
presets :: [(Text, Text, Text)]
presets =
    [ ("today", "2026-03-05", "Today")
    , ("next-week", "2026-03-12", "Next week")
    ]

spec :: Spec
spec = do
    describe "jsonText" $ do
        it "renders scalars as compact JSON" $ do
            jsonText (A.toJSON (5 :: Int)) `shouldBe` "5"
            jsonText (A.toJSON ("hi" :: Text)) `shouldBe` "\"hi\""
            jsonText A.Null `shouldBe` "null"
            jsonText (A.toJSON True) `shouldBe` "true"
        it "renders arrays in order" $
            jsonText (A.toJSON [1, 2, 3 :: Int]) `shouldBe` "[1,2,3]"
        it "renders objects as compact JSON" $
            jsonText (A.object ["k" A..= ("v" :: Text)]) `shouldBe` "{\"k\":\"v\"}"
        it "renders nested row snapshots" $
            jsonText (A.object ["before" A..= A.object ["x" A..= (1 :: Int)]])
                `shouldBe` "{\"before\":{\"x\":1}}"
        it "escapes quotes and control characters" $
            jsonText (A.toJSON ("a\"b\n" :: Text)) `shouldBe` "\"a\\\"b\\n\""
    describe "resolveDayParams" $ do
        it "leaves both bounds open without params" $
            resolveDayParams presets [] `shouldBe` (Nothing, Nothing)
        it "passes the typed from/to days through" $
            resolveDayParams presets [("from", "2026-03-01"), ("to", "2026-03-31")]
                `shouldBe` (Just "2026-03-01", Just "2026-03-31")
        it "a chosen from-preset overrides the typed value" $
            resolveDayParams presets [("from", "2026-03-01"), ("frompreset", "today")]
                `shouldBe` (Just "2026-03-05", Nothing)
        it "resolves the to-preset" $
            resolveDayParams presets [("topreset", "next-week")]
                `shouldBe` (Nothing, Just "2026-03-12")
        it "an unknown preset value falls back to the typed value" $
            resolveDayParams presets [("frompreset", "nope"), ("from", "2026-03-01")]
                `shouldBe` (Just "2026-03-01", Nothing)
        it "?all opens both bounds, even with typed values" $
            resolveDayParams presets [("all", ""), ("from", "2026-03-01")]
                `shouldBe` (Nothing, Nothing)
        it "without presets a preset param is ignored" $
            resolveDayParams [] [("frompreset", "today")]
                `shouldBe` (Nothing, Nothing)
