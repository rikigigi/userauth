{-# LANGUAGE OverloadedStrings #-}
-- | Tests of the authentication primitives ("Auth"):
--
--   * Base32 codec: RFC 4648 test vectors and round trips.
--
--   * HOTP: RFC 4226 Appendix D test vectors (6 digits).
--
--   * TOTP: RFC 6238 Appendix B test vectors (SHA1, 30 s, mod 10^6).
--
--   * the Argon2id password round trip and the 'Auth.checkLogin' decision
--     (password first, TOTP only when the user has a secret).
--
--   * the otpauth URI and the terminal QR rendering.
module AuthSpec (spec) where

import Data.Text (Text)
import qualified Data.Text as T
import Data.Time.Clock (UTCTime)
import Data.Time.Clock.POSIX (posixSecondsToUTCTime)
import Data.Word (Word32)
import Test.Hspec

import Auth
import qualified Data.ByteString (ByteString)
import qualified Data.ByteString.Char8 (pack)

-- | The shared secret of the RFC 4226 / RFC 6238 test vectors, 20 bytes.
rfcSecretBytes :: Data.ByteString.ByteString
rfcSecretBytes = Data.ByteString.Char8.pack "12345678901234567890"

rfcSecret :: Text
rfcSecret = base32Encode rfcSecretBytes

spec :: Spec
spec = do
    describe "base32 (RFC 4648)" $ do
        it "encodes the RFC 4648 test vectors (unpadded)" $ do
            mapM_
                (\(plain, enc) -> base32Encode (Data.ByteString.Char8.pack plain) `shouldBe` enc)
                [ ("f", "MY")
                , ("fo", "MZXQ")
                , ("foo", "MZXW6")
                , ("foob", "MZXW6YQ")
                , ("fooba", "MZXW6YTB")
                , ("foobar", "MZXW6YTBOI")
                ]
        it "decodes them back (padding and lowercase tolerated)" $ do
            mapM_
                (\(plain, enc) -> base32Decode enc `shouldBe` Just (Data.ByteString.Char8.pack plain))
                [ ("f", "MY======")
                , ("foo", "mzxw6===")
                , ("foobar", "mzxw6ytboi======")
                ]
        it "round-trips a 20-byte secret" $ do
            let bytes = Data.ByteString.Char8.pack "ABCDEFGHIJKLMNOPQRST"
            base32Decode (base32Encode bytes) `shouldBe` Just bytes
        it "rejects garbage" $ do
            base32Decode "not base32 at all!" `shouldBe` Nothing

    describe "HOTP (RFC 4226 Appendix D)" $ do
        it "matches the published counter/code table" $ do
            mapM_
                (\(counter, code) -> hotp6 rfcSecretBytes counter `shouldBe` code)
                [ (0, 755224)
                , (1, 287082)
                , (2, 359152)
                , (3, 969429)
                , (4, 338314)
                , (5, 254676)
                , (6, 287922)
                , (7, 162583)
                , (8, 399871)
                , (9, 520489)
                ]

    describe "TOTP (RFC 6238 Appendix B, SHA1)" $ do
        it "matches the published unixtime/code table" $ do
            mapM_
                (\(unix, code) -> totpCodeAt rfcSecret (posixSecondsToUTCTime unix) `shouldBe` Just code)
                [ (59, 287082)
                , (1111111109, 81804)
                , (1111111111, 50471)
                , (1234567890, 5924)
                , (2000000000, 279037)
                , (20000000000, 353130)
                ]

    describe "TOTP verification" $ do
        let now = posixSecondsToUTCTime (30 * 1000000) :: UTCTime
            codeAt t = maybe 0 id (totpCodeAt rfcSecret t)
            codeNow = codeAt now
        it "accepts the current code" $ do
            totpVerify rfcSecret now (showCode codeNow) `shouldBe` True
            -- and reports the matched step (the replay guard key)
            totpVerifyStep rfcSecret now (showCode codeNow) `shouldBe` Just 1000000
        it "accepts one period of drift in both directions" $ do
            totpVerify rfcSecret now (showCode (codeAt (posixSecondsToUTCTime (30 * 1000000 - 30)))) `shouldBe` True
            totpVerify rfcSecret now (showCode (codeAt (posixSecondsToUTCTime (30 * 1000000 + 30)))) `shouldBe` True
        it "rejects older codes, wrong codes and empty input" $ do
            totpVerify rfcSecret now (showCode (codeAt (posixSecondsToUTCTime (30 * 1000000 - 60)))) `shouldBe` False
            totpVerify rfcSecret now "000000" `shouldBe` False
            totpVerify rfcSecret now "" `shouldBe` False
            totpVerify rfcSecret now "12345" `shouldBe` False
            totpVerifyStep rfcSecret now "12345" `shouldBe` Nothing
        it "ignores the spaces the authenticator apps sometimes add" $ do
            let spaced = T.take 3 (showCode codeNow) <> " " <> T.drop 3 (showCode codeNow)
            totpVerify rfcSecret now spaced `shouldBe` True

    describe "Argon2id passwords" $ do
        it "hashes and verifies" $ do
            h <- hashPasswordText "swordfish"
            h `shouldSatisfy` T.isPrefixOf "$argon2id$"
            verifyPasswordText "swordfish" h `shouldReturn` True
            verifyPasswordText "Swordfish" h `shouldReturn` False
        it "never matches an empty hash" $
            verifyPasswordText "swordfish" "" `shouldReturn` False

    describe "checkLogin" $ do
        it "without TOTP: the password alone decides" $ do
            h <- hashPasswordText "swordfish"
            let now = posixSecondsToUTCTime 0
            checkLogin (Just h) Nothing "swordfish" "" now `shouldReturn` LoginOk
            checkLogin (Just h) Nothing "wrong" "" now `shouldReturn` LoginRejected
        it "with TOTP: both factors are needed, the matched step comes back" $ do
            h <- hashPasswordText "swordfish"
            let now = posixSecondsToUTCTime 0
                code = maybe "0" showCode (totpCodeAt rfcSecret now)
            checkLogin (Just h) (Just rfcSecret) "swordfish" code now
                `shouldReturn` LoginOkTotp 0
            checkLogin (Just h) (Just rfcSecret) "swordfish" "" now `shouldReturn` LoginRejected
            checkLogin (Just h) (Just rfcSecret) "wrong" code now `shouldReturn` LoginRejected
        it "a user without password hash cannot log in" $ do
            let now = posixSecondsToUTCTime 0
            checkLogin Nothing Nothing "anything" "" now `shouldReturn` LoginRejected

    describe "login throttle" $ do
        let t0 = posixSecondsToUTCTime 0
            t1 = posixSecondsToUTCTime 60
            tLock = posixSecondsToUTCTime (loginThrottleWindow - 1)
            tAfter = posixSecondsToUTCTime loginThrottleWindow
        it "allows attempts below the threshold" $
            throttleAllows t1 (ThrottleState (loginThrottleMax - 1) t0) `shouldBe` True
        it "locks the ident after the threshold, until the window expires" $ do
            let locked = ThrottleState loginThrottleMax t0
            throttleAllows t1 locked `shouldBe` False
            throttleAllows tLock locked `shouldBe` False
            throttleAllows tAfter locked `shouldBe` True
        it "reports the remaining lockout time while locked" $ do
            let locked = ThrottleState loginThrottleMax t0
            throttleLockedFor t1 locked `shouldBe` Just (loginThrottleWindow - 60)
            throttleLockedFor tLock locked `shouldBe` Just 1
            throttleLockedFor tAfter locked `shouldBe` Nothing
            throttleLockedFor t1 (ThrottleState (loginThrottleMax - 1) t0) `shouldBe` Nothing
        it "records failures and resets an expired window" $ do
            throttleRecordFailure t0 (ThrottleState 0 t0) `shouldBe` ThrottleState 1 t0
            throttleRecordFailure t1 (ThrottleState 1 t0) `shouldBe` ThrottleState 2 t0
            throttleRecordFailure tAfter (ThrottleState loginThrottleMax t0)
                `shouldBe` ThrottleState 1 tAfter

    describe "otpauth URI and QR" $ do
        it "builds the Google Authenticator URI" $ do
            let uri = otpauthUri "alice" rfcSecret
            uri `shouldSatisfy` T.isPrefixOf "otpauth://totp/userauth:alice?"
            uri `shouldSatisfy` T.isInfixOf ("secret=" <> rfcSecret)
            uri `shouldSatisfy` T.isInfixOf "issuer=userauth"
        it "labels the URI with an explicit issuer (the app's uaTotpIssuer)" $ do
            let uri = otpauthUriWithIssuer "example-app" "alice" rfcSecret
            uri `shouldSatisfy` T.isPrefixOf "otpauth://totp/example-app:alice?"
            uri `shouldSatisfy` T.isInfixOf ("secret=" <> rfcSecret)
            uri `shouldSatisfy` T.isInfixOf "issuer=example-app"
            uri `shouldNotSatisfy` T.isInfixOf "userauth"
        it "keeps the default issuer for otpauthUri (the class default)" $ do
            defaultTotpIssuer `shouldBe` "userauth"
            otpauthUri "alice" rfcSecret `shouldBe` otpauthUriWithIssuer defaultTotpIssuer "alice" rfcSecret
        it "renders the setup payload as terminal ASCII art" $ do
            let qr = qrAscii (otpauthUri "alice" rfcSecret)
            qr `shouldSatisfy` maybe False (\q -> T.length q > 100 && T.isInfixOf "\9608" q)
        it "renders the setup payload as an inline SVG" $ do
            let svg = qrSvg (otpauthUri "alice" rfcSecret)
            svg `shouldSatisfy` maybe False (T.isPrefixOf "<svg xmlns")
            svg `shouldSatisfy` maybe False (T.isInfixOf "<rect")
            svg `shouldSatisfy` maybe False (T.isSuffixOf "</svg>")
  where
    showCode :: Word32 -> Text
    showCode c = T.justifyRight 6 '0' (T.pack (show c))