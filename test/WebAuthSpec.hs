{-# LANGUAGE OverloadedStrings #-}
-- | The pure login logic of \"Userauth.Web.Auth\": the
-- message builders and the setup/ session-key readers that the generic
-- login/logout handlers share by every app.
module WebAuthSpec (spec) where

import qualified Data.Text as T
import Data.Time.Calendar (fromGregorian)
import Data.Time.Clock (UTCTime (..))
import Test.Hspec

import qualified AuthModel
import Userauth.Web.Auth (lockoutMessage, needsSetup, readSessionUserId, totpReplayMessage)

-- a user row with no TOTP secret, not exempt, password chosen by the user
user :: AuthModel.User
user =
    AuthModel.User
        { AuthModel.userIdent = "tester"
        , AuthModel.userDisplayName = "Tester"
        , AuthModel.userPasswordHash = Just "$argon2id$..."
        , AuthModel.userTotpSecret = Nothing
        , AuthModel.userTotpLastStep = Nothing
        , AuthModel.userTotpPendingSecret = Nothing
        , AuthModel.userMustChangePassword = False
        , AuthModel.userTotpExempt = False
        , AuthModel.userCreatedAt = UTCTime (fromGregorian 2026 1 1) 0
        }

spec :: Spec
spec = do
    describe "lockoutMessage" $ do
        it "rounds the remaining lockout up to whole minutes" $ do
            lockoutMessage 90
                `shouldBe` "Too many failed login attempts: this login is blocked for another 2 minute(s). Wait, then try again with a fresh code."
            lockoutMessage 900
                `shouldBe` "Too many failed login attempts: this login is blocked for another 15 minute(s). Wait, then try again with a fresh code."
        it "never says less than one minute" $ do
            lockoutMessage 59
                `shouldBe` "Too many failed login attempts: this login is blocked for another 1 minute(s). Wait, then try again with a fresh code."
            lockoutMessage 0
                `shouldBe` "Too many failed login attempts: this login is blocked for another 1 minute(s). Wait, then try again with a fresh code."
    describe "totpReplayMessage" $ do
        it "tells that the code was already used, never again" $ do
            totpReplayMessage `shouldSatisfy` T.isInfixOf "already used"
            totpReplayMessage `shouldSatisfy` T.isInfixOf "never again"
            T.length totpReplayMessage `shouldSatisfy` (> 0)
    describe "needsSetup" $ do
        it "is True while the password was chosen by somebody else" $
            needsSetup user{AuthModel.userMustChangePassword = True} `shouldBe` True
        it "is True when no TOTP secret is enrolled and the user is not exempt" $
            needsSetup user `shouldBe` True
        it "is False for an exempt user without a secret" $
            needsSetup user{AuthModel.userTotpExempt = True} `shouldBe` False
        it "is False once a TOTP secret is enrolled" $
            needsSetup user{AuthModel.userTotpSecret = Just "JBSWY3DPEHPK3PXP"} `shouldBe` False
    describe "readSessionUserId" $ do
        it "reads the numeric user row id of the \"_uid\" session value" $
            readSessionUserId "42" `shouldBe` Just 42
        it "rejects empty and malformed values" $ do
            readSessionUserId "" `shouldBe` Nothing
            readSessionUserId "abc" `shouldBe` Nothing
            readSessionUserId "42x" `shouldBe` Nothing
            readSessionUserId "-1" `shouldBe` Just (-1)
