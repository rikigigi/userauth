{-# LANGUAGE OverloadedStrings #-}
-- | The shared display/date helpers of "Userauth.Web.Format": the pure
-- formatting moved out of the host applications into the library, so
-- every app renders identically.
module WebFormatSpec (spec) where

import Data.Time.Calendar (fromGregorian)
import Data.Time.Clock (UTCTime (..))
import Test.Hspec

import Userauth.Web.Context (sessionUserKey)
import Userauth.Web.Format

-- 2026-03-05 12:34:56 UTC (a Thursday)
t :: UTCTime
t = UTCTime (fromGregorian 2026 3 5) (12 * 3600 + 34 * 60 + 56)

spec :: Spec
spec = do
    describe "tshow" $ do
        it "renders Show values as Text" $ do
            tshow (42 :: Int) `shouldBe` "42"
            tshow ("x" :: String) `shouldBe` "\"x\""
            tshow (Just True) `shouldBe` "Just True"
    describe "fmtUtc" $
        it "formats yyyy-mm-dd HH:MM (UTC, minutes precision)" $
            fmtUtc t `shouldBe` "2026-03-05 12:34"
    describe "fmtUtcWd" $
        it "prefixes the weekday" $
            fmtUtcWd t `shouldBe` "Thu 2026-03-05 12:34"
    describe "fmtDay / parseDay" $ do
        it "round-trips a yyyy-mm-dd day" $ do
            let d = fromGregorian 2026 12 31
            parseDay (fmtDay d) `shouldBe` Just d
        it "formats as yyyy-mm-dd" $
            fmtDay (fromGregorian 2026 3 5) `shouldBe` "2026-03-05"
        it "rejects a malformed day" $
            parseDay "not-a-date" `shouldBe` Nothing
    describe "dayStart" $ do
        it "is the start of the day in UTC" $
            dayStart "2026-03-05" `shouldBe` Just (UTCTime (fromGregorian 2026 3 5) 0)
        it "is Nothing on a malformed day" $
            dayStart "5/3/2026" `shouldBe` Nothing
    describe "dayRange" $ do
        it "from is inclusive, to exclusive at the start of the next day" $
            dayRange (Just "2026-03-01") (Just "2026-03-05")
                `shouldBe` ( Just (UTCTime (fromGregorian 2026 3 1) 0)
                           , Just (UTCTime (fromGregorian 2026 3 6) 0)
                           )
        it "missing params leave the bound open" $
            dayRange Nothing Nothing `shouldBe` (Nothing, Nothing)
        it "a malformed param leaves its bound open" $
            dayRange (Just "x") (Just "2026-03-05")
                `shouldBe` (Nothing, Just (UTCTime (fromGregorian 2026 3 6) 0))
    describe "inDayRange" $ do
        let bounds = dayRange (Just "2026-03-01") (Just "2026-03-05")
        it "keeps the days inside [from, to]" $ do
            inDayRange bounds (UTCTime (fromGregorian 2026 3 1) 0) `shouldBe` True
            inDayRange bounds (UTCTime (fromGregorian 2026 3 5) 0) `shouldBe` True
            inDayRange bounds (UTCTime (fromGregorian 2026 3 4) 86399) `shouldBe` True
        it "drops the days outside" $ do
            inDayRange bounds (UTCTime (fromGregorian 2026 2 28) 86399) `shouldBe` False
            inDayRange bounds (UTCTime (fromGregorian 2026 3 6) 0) `shouldBe` False
        it "open bounds keep everything on that side" $
            inDayRange (Nothing, Nothing) t `shouldBe` True
    describe "sessionUserKey" $
        it "is the \"_uid\" session key both apps read and write" $
            sessionUserKey `shouldBe` "_uid"
