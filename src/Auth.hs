{-# LANGUAGE OverloadedStrings #-}
-- | Authentication primitives: Argon2id password hashing, TOTP (RFC 4226 /
-- RFC 6238), the login decision and the login-throttle policy.
--
-- * Passwords are stored as PHC-format Argon2id hashes ('hashPasswordText')
--   in @User.passwordHash@ (Argon2id is the current OWASP recommendation).
--   A @Nothing@ hash means the account cannot log in (e.g. the system user).
--
-- * TOTP secrets are 20 random bytes ('newTotpSecret'), stored Base32
--   encoded in @User.totpSecret@. A @Nothing@ secret disables the second
--   factor for that user.
--
-- * The throttle is a fixed-window counter per login ident
--   ('ThrottleState'): after 'loginThrottleMax' failures inside
--   'loginThrottleWindow' the ident is locked out for the same duration.
--
-- TOTP is implemented directly on crypton's HMAC-SHA1 instead of pulling in
-- a library: the only maintained Haskell package (OTP, haskell-hvr) does not
-- build against our toolchain (base < 4.20). The algorithm is ~20 lines and
-- is pinned by the RFC test vectors in @test/AuthSpec.hs@.
module Auth
    ( hashPasswordText
    , verifyPasswordText
    , LoginResult (..)
    , checkLogin
    , loginThrottleMax
    , loginThrottleWindow
    , ThrottleState (..)
    , throttleAllows
    , throttleLockedFor
    , throttleRecordFailure
    , newTotpSecret
    , base32Encode
    , base32Decode
    , hotp6
    , totpCodeAt
    , totpVerifyStep
    , totpVerify
    , otpauthUri
    , otpauthUriWithIssuer
    , defaultTotpIssuer
    , qrAscii
    , qrSvg
    ) where

import Control.Monad.IO.Class (MonadIO, liftIO)
import qualified Data.Bits (shiftL, shiftR, (.&.), (.|.))
import qualified Data.ByteString (ByteString, concat, empty, index, pack, unpack)
import Data.Char (ord, toUpper)
import Data.Maybe (isJust, isNothing, listToMaybe)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Word (Word32, Word64, Word8)
import Data.Time.Clock (NominalDiffTime, UTCTime, diffUTCTime)
import Data.Time.Clock.POSIX (utcTimeToPOSIXSeconds)

import Crypto.Hash (SHA1 (..))
import Crypto.MAC.HMAC (HMAC, hmac)
import qualified Data.ByteArray (convert)
import Data.Password.Argon2
    ( PasswordCheck (..)
    , PasswordHash (..)
    , checkPassword
    , hashPassword
    , mkPassword
    )
import System.Entropy (getEntropy)

import qualified Codec.QRCode (ErrorLevel (..), TextEncoding (..), defaultQRCodeOptions, encode, qrImageSize)
import Codec.QRCode.Data.QRImage (toMatrix)

-- ----------------------------------------------------------------- password

-- | Hash a password with Argon2id (default parameters) and return the
-- PHC-format string to store in @User.passwordHash@.
hashPasswordText :: Text -> IO Text
hashPasswordText pw = do
    PasswordHash h <- hashPassword (mkPassword pw)
    pure h

-- | Verify a password against a stored PHC-format hash. An empty or absent
-- hash never matches.
verifyPasswordText :: Text -> Text -> IO Bool
verifyPasswordText pw h
    | T.null h = pure False
    | otherwise =
        pure (checkPassword (mkPassword pw) (PasswordHash h) == PasswordCheckSuccess)

-- | The whole login decision in one place, used by the web login handler
-- and the tests: password first, then the TOTP second factor when the user
-- has a secret. The time is the request time; TOTP accepts the codes of the
-- neighbouring periods (@+\/-1 step@) to tolerate clock drift.
-- | The result of the login decision: reports the matched TOTP step so the
-- caller can reject replays of an already used code ('Db.acceptTotpStep').
data LoginResult
    = LoginRejected
    | LoginOk -- ^ password only: the user has no TOTP secret
    | LoginOkTotp !Word64 -- ^ password + TOTP, matched at this step
    deriving (Eq, Show)

checkLogin
    :: MonadIO m
    => Maybe Text  -- ^ stored password hash (Nothing = login disabled)
    -> Maybe Text  -- ^ stored Base32 TOTP secret (Nothing = no 2FA)
    -> Text        -- ^ password as typed by the user
    -> Text        -- ^ 6-digit code as typed by the user (may be empty)
    -> UTCTime
    -> m LoginResult
checkLogin mbHash mbSecret pw code now = liftIO $ do
    pwOk <- case mbHash of
        Nothing -> pure False
        Just h -> verifyPasswordText pw h
    if not pwOk
        then pure LoginRejected
        else case mbSecret of
            Nothing -> pure LoginOk
            Just secret -> pure (maybe LoginRejected LoginOkTotp (totpVerifyStep secret now code))

-- ------------------------------------------------------- login throttling
--
-- The policy in pure form (the state lives in an IORef of the web app):
-- a fixed window counting the failed attempts of one ident.

-- | How many failures lock an ident out, and for how long.
loginThrottleMax :: Int
loginThrottleMax = 5

loginThrottleWindow :: NominalDiffTime
loginThrottleWindow = 15 * 60

-- | The failed attempts of one login ident inside the current window.
data ThrottleState = ThrottleState
    { tsFailures :: !Int
    , tsWindowStart :: !UTCTime
    }
    deriving (Eq, Show)

-- | Is an ident in this state allowed to attempt a login at 'now'?
throttleAllows :: UTCTime -> ThrottleState -> Bool
throttleAllows now ts = isNothing (throttleLockedFor now ts)

-- | While a locked ident stays locked: how much of the lockout window is
-- still left at 'now' ('Nothing' when the ident is not locked). The web
-- login page shows this to the user ("blocked for another N minutes").
throttleLockedFor :: UTCTime -> ThrottleState -> Maybe NominalDiffTime
throttleLockedFor now ts
    | tsFailures ts >= loginThrottleMax
    , diff < loginThrottleWindow = Just (loginThrottleWindow - diff)
    | otherwise = Nothing
  where
    diff = diffUTCTime now (tsWindowStart ts)

-- | Record one more failure of this ident at 'now'. A state whose window
-- has expired starts a fresh one.
throttleRecordFailure :: UTCTime -> ThrottleState -> ThrottleState
throttleRecordFailure now ts
    | diffUTCTime now (tsWindowStart ts) >= loginThrottleWindow = ThrottleState 1 now
    | otherwise = ts{tsFailures = tsFailures ts + 1}

-- -------------------------------------------------------------------- TOTP

-- | RFC 4226: the 6-digit HOTP value for a counter.
hotp6 :: Data.ByteString.ByteString -> Word64 -> Word32
hotp6 key counter =
    dynamicTruncation `mod` 1000000
  where
    msg = Data.ByteString.pack [fromIntegral (counter `Data.Bits.shiftR` s) | s <- [56, 48 .. 0]]
    dig = hmac key msg :: HMAC SHA1
    hs = Data.ByteArray.convert dig :: Data.ByteString.ByteString
    off = fromIntegral (Data.ByteString.index hs 19 Data.Bits..&. (0x0f :: Word8))
    byte i = Data.ByteString.index hs (off + i) :: Word8
    dynamicTruncation
        = ((fromIntegral (byte 0 Data.Bits..&. 0x7f) :: Word32) `Data.Bits.shiftL` 24)
        Data.Bits..|. (fromIntegral (byte 1) `Data.Bits.shiftL` 16)
        Data.Bits..|. (fromIntegral (byte 2) `Data.Bits.shiftL` 8)
        Data.Bits..|. fromIntegral (byte 3)

-- | RFC 6238 parameters used by this application (Google Authenticator
-- compatible): SHA1, 30-second period, 6 digits.
totpPeriodSeconds :: Num a => a
totpPeriodSeconds = 30

-- | The TOTP step a given time falls into.
totpStep :: UTCTime -> Word64
totpStep t = floor (realToFrac (utcTimeToPOSIXSeconds t) / totpPeriodSeconds :: Double)

-- | The valid TOTP code at a given time (useful for tests and for telling
-- the user what the server expects).
totpCodeAt :: Text -> UTCTime -> Maybe Word32
totpCodeAt secret t = do
    key <- base32Decode secret
    pure (hotp6 key (totpStep t))

-- | Verify a 6-digit TOTP input at time @now@, accepting the neighbouring
-- steps (+\/-1 period) for clock drift, and report the step whose
-- code matched (so the caller can store it and reject replays of an
-- already used code). Unknown secrets or unparsable
-- inputs never verify. (The window is built with a list comprehension over
-- [-1,0,1], not with an enum range, so the wrap-around at step 0 cannot
-- produce an empty candidate list.)
totpVerifyStep :: Text -> UTCTime -> Text -> Maybe Word64
totpVerifyStep secret now input
    | Just key <- base32Decode secret
    , Just code <- readMaybeWord32 (T.filter (/= ' ') input) =
        listToMaybe
            [ s
            | d <- [-1, 0, 1 :: Int]
            , let s = step + fromIntegral d
            , hotp6 key s == code
            ]
    | otherwise = Nothing
  where
    -- the +(-1) at step 0 wraps around; the wrapped candidate simply
    -- never matches
    step = totpStep now

-- | The boolean form of 'totpVerifyStep'.
totpVerify :: Text -> UTCTime -> Text -> Bool
totpVerify secret now input = isJust (totpVerifyStep secret now input)

readMaybeWord32 :: Text -> Maybe Word32
readMaybeWord32 t
    | T.all (\c -> c >= '0' && c <= '9') t
    , not (T.null t)
    , length (T.unpack t) <= 10 =
        Just (foldl (\acc c -> acc * 10 + fromIntegral (ord c - ord '0')) 0 (T.unpack t))
    | otherwise = Nothing

-- | A fresh 20-byte (160 bit) TOTP secret, the size recommended by RFC 4226
-- for SHA1.
newTotpSecret :: IO Data.ByteString.ByteString
newTotpSecret = getEntropy 20

-- | The default issuer label of the otpauth:\/\/ URIs (the account label
-- the authenticator app shows). The shared web pages take the issuer from
-- the app's 'Userauth.Web.Site.uaTotpIssuer' class method (default: this
-- one); the CLI keeps the default.
defaultTotpIssuer :: Text
defaultTotpIssuer = "userauth"

-- | The otpauth:\/\/ URI that smartphone authenticator apps import (the
-- payload encoded in the setup QR code), with the 'defaultTotpIssuer'
-- label. See 'otpauthUriWithIssuer' for an explicit issuer.
otpauthUri :: Text -> Text -> Text
otpauthUri = otpauthUriWithIssuer defaultTotpIssuer

-- | 'otpauthUri' with an explicit issuer label: both the label in the URI
-- path (@otpauth:\/\/totp\/<issuer>:<ident>@) and the @issuer@ query
-- parameter come from it, so the account is labeled with the app the user
-- enrolls in (e.g. the host application's name).
otpauthUriWithIssuer :: Text -> Text -> Text -> Text
otpauthUriWithIssuer issuer ident secret = T.concat
    [ "otpauth://totp/", issuer, ":", ident
    , "?secret=", secret
    , "&issuer=", issuer
    , "&algorithm=SHA1&digits=6&period=", T.pack (show (totpPeriodSeconds :: Int))
    ]

-- ------------------------------------------------------------------ base32

-- | RFC 4648 Base32, unpadded (the encoding used for TOTP secrets).
base32Encode :: Data.ByteString.ByteString -> Text
base32Encode bytes = T.pack (concatMap group8 (chunksOf5 (Data.ByteString.unpack bytes)))
  where
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    chunksOf5 [] = []
    chunksOf5 bs = let (g, rest) = splitAt 5 bs in g : chunksOf5 rest
    group8 g =
        let n = foldl (\acc w -> acc * 256 + fromIntegral w) (0 :: Integer) g
            bits = length g * 8
            chars = (bits + 4) `div` 5
            get i = fromIntegral ((n `bitsAt` (bits - 5 * (i + 1))) Data.Bits..&. 31) :: Int
        in [alphabet !! get i | i <- [0 .. chars - 1]]

-- | MSB-first bit extraction: a non-negative shift reads from the right,
-- a negative shift pads on the right instead (the group does not fill the
-- last 5-bit character).
bitsAt :: Integer -> Int -> Integer
bitsAt n s
    | s >= 0 = n `Data.Bits.shiftR` s
    | otherwise = n `Data.Bits.shiftL` (-s)

base32Decode :: Text -> Maybe Data.ByteString.ByteString
base32Decode t0 = do
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        cleaned = map toUpper (filter (\c -> c /= '=' && c /= ' ') (T.unpack t0))
    values <- mapM (`lookup` zip alphabet [(0 :: Integer) ..]) cleaned
    if null values
        then Just Data.ByteString.empty
        else Data.ByteString.concat <$> mapM group5 (chunksOf8 values)
  where
    chunksOf8 [] = []
    chunksOf8 vs = let (g, rest) = splitAt 8 vs in g : chunksOf8 rest
    group5 :: [Integer] -> Maybe Data.ByteString.ByteString
    group5 g =
        let n = foldl (\acc v -> acc * 32 + v) (0 :: Integer) g
            bits = length g * 5
            chars = bits `div` 8
            get i = fromIntegral ((n `bitsAt` (bits - 8 * (i + 1))) Data.Bits..&. 0xff) :: Word8
        in if chars == 0
            then Just Data.ByteString.empty
            else Just (Data.ByteString.pack [get i | i <- [0 .. chars - 1]])

-- ---------------------------------------------------------------------- QR

-- | Render a payload as a scannable QR code for a light-background
-- terminal: two characters per module (characters are about twice as tall
-- as wide) with a 4-module quiet zone. @Nothing@ when the payload cannot be
-- encoded.
qrAscii :: Text -> Maybe Text
qrAscii payload = do
    img <- Codec.QRCode.encode
        (Codec.QRCode.defaultQRCodeOptions Codec.QRCode.M)
        Codec.QRCode.Utf8WithoutECI
        payload
    let n = Codec.QRCode.qrImageSize img
        matrix = toMatrix True False img :: [[Bool]]
        quiet = 4
        black r c = r >= 0 && r < n && c >= 0 && c < n && matrix !! r !! c
        row r = T.concat [if black r c then "\9608\9608" else "  " | c <- [-quiet .. n + quiet - 1]]
    pure (T.unlines [row r | r <- [-quiet .. n + quiet - 1]])

-- | Render a payload as a scannable QR code for a web page: a
-- self-contained SVG (one rect per dark module, a 4-module white quiet
-- zone), small enough to inline in the setup page. @Nothing@ when the
-- payload cannot be encoded.
qrSvg :: Text -> Maybe Text
qrSvg payload = do
    img <- Codec.QRCode.encode
        (Codec.QRCode.defaultQRCodeOptions Codec.QRCode.M)
        Codec.QRCode.Utf8WithoutECI
        payload
    let n = Codec.QRCode.qrImageSize img
        matrix = toMatrix True False img :: [[Bool]]
        quiet = 4 :: Int
        total = n + 2 * quiet
        black r c = r >= 0 && r < n && c >= 0 && c < n && matrix !! r !! c
        rects =
            T.concat
                [ "<rect x=\"" <> T.pack (show (quiet + c))
                    <> "\" y=\"" <> T.pack (show (quiet + r))
                    <> "\" width=\"1\" height=\"1\"/>"
                | r <- [0 .. n - 1]
                , c <- [0 .. n - 1]
                , black r c
                ]
    pure $ T.concat
        [ "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 "
        , T.pack (show total), " ", T.pack (show total)
        , "\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"TOTP setup QR code\">"
        , "<rect width=\"", T.pack (show total), "\" height=\"", T.pack (show total)
        , "\" fill=\"#ffffff\"/>"
        , "<g fill=\"#000000\">"
        , rects
        , "</g></svg>"
        ]
