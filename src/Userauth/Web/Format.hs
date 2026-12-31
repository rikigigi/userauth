{-# LANGUAGE OverloadedStrings #-}
-- | The shared display and date helpers of the user-admin pages: the
-- single definitions of the formatting functions every application
-- renders identically, moved out of the host apps into this library so
-- the shared pages in "Userauth.Web" and the apps' own pages cannot
-- drift apart.
--
-- Everything here is pure: no Yesod, no application Foundation, so the
-- functions are unit-testable without a running site.
module Userauth.Web.Format
    ( tshow
    , fmtUtc
    , fmtUtcWd
    , fmtDay
    , parseDay
    , dayStart
    , dayRange
    , inDayRange
    ) where

import Data.Text (Text)
import qualified Data.Text as T
import Data.Time.Calendar (Day, addDays)
import Data.Time.Clock (UTCTime (..))
import Data.Time.Format (defaultTimeLocale, formatTime, parseTimeM)

-- | 'show' as 'Text' (the display of ids, sizes, timestamps in the
-- pages). The single definition of the apps' former local @tshow@.
tshow :: Show a => a -> Text
tshow = T.pack . show

-- | Display format for the web pages (the DB stores UTCTime):
-- yyyy-mm-dd HH:MM, minute precision.
fmtUtc :: UTCTime -> Text
fmtUtc = T.pack . formatTime defaultTimeLocale "%Y-%m-%d %H:%M"

-- | Display format with the day of the week (availability intervals: the
-- weekday of a recurring interval is what the user reads).
fmtUtcWd :: UTCTime -> Text
fmtUtcWd = T.pack . formatTime defaultTimeLocale "%a %Y-%m-%d %H:%M"

-- | Display format of a day (yyyy-mm-dd), the format of the date inputs.
fmtDay :: Day -> Text
fmtDay = T.pack . formatTime defaultTimeLocale "%Y-%m-%d"

-- | Parse a yyyy-mm-dd day.
parseDay :: Text -> Maybe Day
parseDay t = parseTimeM True defaultTimeLocale "%Y-%m-%d" (T.unpack t)

-- | The start of a yyyy-mm-dd day, in UTC.
dayStart :: Text -> Maybe UTCTime
dayStart t = do
    d <- parseDay t
    pure (UTCTime d 0)

-- | The from/to date-interval query params (yyyy-mm-dd) as comparison
-- bounds: from is inclusive, to is exclusive at the start of the next
-- day. Nothing on each side when the param is missing or invalid.
dayRange :: Maybe Text -> Maybe Text -> (Maybe UTCTime, Maybe UTCTime)
dayRange mfrom mto =
    ( mfrom >>= dayStart
    , nextDay <$> (mto >>= dayStart)
    )
  where
    nextDay (UTCTime d _) = UTCTime (addDays 1 d) 0

-- | Does a time fall inside the 'dayRange' bounds? A missing bound is
-- open on that side.
inDayRange :: (Maybe UTCTime, Maybe UTCTime) -> UTCTime -> Bool
inDayRange (mlo, mhi) t = maybe True (t >=) mlo && maybe True (t <) mhi
