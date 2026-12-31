{-# LANGUAGE OverloadedStrings #-}
-- | The pure parts of the user detail pages and of the shared grant form:
-- the grant entity options built from the app's auth
-- registry (never a hardcoded entity list), the grant scope parsing, the
-- admin password-reset validation, the role-membership POST parsing and
-- diff, and the per-user audit trail filter - asserted without a running
-- site.
module WebUserDetailSpec (spec) where

import Data.Int (Int64)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Time.Calendar (fromGregorian)
import Data.Time.Clock (UTCTime (..))
import Database.Persist (Entity (..))
import Database.Persist.Sqlite (toSqlKey)
import Test.Hspec

import qualified AuthModel
import qualified DbAuth
import Userauth.Web.Grants
    ( GrantForm (..)
    , grantEntityOptions
    , grantScopeOf
    )
import Userauth.Web.UserDetail
    ( PasswordReset (..)
    , parseRoleKey
    , roleMembershipDiff
    , userAuditTrail
    , userRefKey
    , validatePasswordReset
    )

testTime :: UTCTime
testTime = UTCTime (fromGregorian 2026 10 18) 0

mkUser :: Text -> AuthModel.User
mkUser ident = AuthModel.User
    { AuthModel.userIdent = ident
    , AuthModel.userDisplayName = "Display " <> ident
    , AuthModel.userPasswordHash = Just "h"
    , AuthModel.userTotpSecret = Nothing
    , AuthModel.userTotpLastStep = Nothing
    , AuthModel.userTotpPendingSecret = Nothing
    , AuthModel.userMustChangePassword = False
    , AuthModel.userTotpExempt = True
    , AuthModel.userCreatedAt = testTime
    }

mkAudit :: Text -> Text -> AuthModel.AuditEntry
mkAudit refKey action = AuthModel.AuditEntry
    { AuthModel.auditEntryEntity = "User"
    , AuthModel.auditEntryRefRowId = 1
    , AuthModel.auditEntryRefKey = refKey
    , AuthModel.auditEntryAction = action
    , AuthModel.auditEntryActorId = Nothing
    , AuthModel.auditEntryAt = testTime
    , AuthModel.auditEntryNote = Nothing
    , AuthModel.auditEntryBefore = Nothing
    , AuthModel.auditEntryAfter = Nothing
    , AuthModel.auditEntryIp = Nothing
    }

mkGrantForm :: Text -> Text -> Maybe Int -> Bool -> Bool -> GrantForm
mkGrantForm entity scope rowKey rd wr = GrantForm
    { gfEntity = entity
    , gfScope = scope
    , gfRowKey = rowKey
    , gfRead = rd
    , gfWrite = wr
    }

spec :: Spec
spec = describe "Userauth.Web.Grants + Userauth.Web.UserDetail (pure parts)" $ do
    describe "grantEntityOptions" $ do
        it "puts the wildcard first and then the registry's entities" $ do
            case grantEntityOptions DbAuth.writePathRegistry of
                [] -> expectationFailure "grantEntityOptions returned no options"
                (firstOpt : restOpts) -> do
                    firstOpt `shouldBe` ("*", "every entity")
                    map fst restOpts `shouldBe` DbAuth.libraryEntities
        it "comes from the app registry, not from a hardcoded list" $ do
            let registry = DbAuth.AuthRegistry
                    { DbAuth.registryKnownEntities = DbAuth.libraryEntities ++ ["TestWidget"]
                    , DbAuth.registrySelfCapableEntities = ["TestWidget"]
                    }
                opts = grantEntityOptions registry
            map fst opts `shouldContain` ["TestWidget"]
            -- entities of another app do not leak into this app's options
            map fst opts `shouldNotContain` ["TestGadget", "TestInvoice"]
    describe "grantScopeOf" $ do
        it "parses table / row / self" $ do
            grantScopeOf (mkGrantForm "User" "table" Nothing True False)
                `shouldBe` Right DbAuth.TableScope
            grantScopeOf (mkGrantForm "User" "row" (Just 7) True False)
                `shouldBe` Right (DbAuth.RowScope 7)
            grantScopeOf (mkGrantForm "TestWidget" "self" Nothing True True)
                `shouldBe` Right DbAuth.SelfScope
        it "rejects the row scope without a key and unknown scopes" $ do
            case grantScopeOf (mkGrantForm "User" "row" Nothing True False) of
                Left e -> e `shouldBe` "the row scope needs a row key"
                Right _ -> expectationFailure "row scope without key was accepted"
            case grantScopeOf (mkGrantForm "User" "galaxy" Nothing True False) of
                Left _ -> pure ()
                Right _ -> expectationFailure "unknown scope was accepted"
    describe "validatePasswordReset" $ do
        it "accepts a matching pair as a reset" $
            validatePasswordReset (Just "secret1") (Just "secret1") False
                `shouldBe` Right (ResetPassword "secret1")
        it "disable wins over the typed passwords" $
            validatePasswordReset (Just "a") (Just "b") True `shouldBe` Right DisableLogin
        it "rejects an empty password" $
            validatePasswordReset (Just "") (Just "") False
                `shouldBe` Left "The password must not be empty"
        it "rejects two different passwords" $
            validatePasswordReset (Just "a") (Just "b") False
                `shouldBe` Left "The two passwords do not match"
        it "rejects a partially typed pair with the generic hint" $
            validatePasswordReset (Just "a") Nothing False
                `shouldBe` Left "Type the new password twice, or tick the box to disable the login"
    describe "parseRoleKey" $ do
        it "parses a bare SQL id" $
            parseRoleKey "42" `shouldBe` Just (toSqlKey 42)
        it "rejects garbage" $ do
            parseRoleKey "abc" `shouldBe` Nothing
            parseRoleKey "42x" `shouldBe` Nothing
            parseRoleKey "" `shouldBe` Nothing
    describe "roleMembershipDiff" $ do
        it "computes (removed, added) between the current and the posted set" $ do
            let (rm, ad) = roleMembershipDiff [toSqlKey 1, toSqlKey 2] [toSqlKey 2, toSqlKey 3]
            rm `shouldBe` [toSqlKey 1]
            ad `shouldBe` [toSqlKey 3]
        it "is empty when nothing changed" $ do
            roleMembershipDiff [toSqlKey 1] [toSqlKey 1] `shouldBe` ([], [])
    describe "userAuditTrail" $ do
        it "keeps only the entries of that user's ref key prefix" $ do
            let ents =
                    [ Entity (toSqlKey 1) (mkAudit "user:bob#1" "update")
                    , Entity (toSqlKey 2) (mkAudit "user:bob2#3" "update")
                    , Entity (toSqlKey 3) (mkAudit "user:bob#2" "login")
                    , Entity (toSqlKey 4) (mkAudit "role:admin#1" "create")
                    ]
                trail = userAuditTrail "bob" ents
            map (AuthModel.auditEntryRefKey . entityVal) trail
                `shouldBe` ["user:bob#1", "user:bob#2"]
        it "caps the trail at 10 entries" $ do
            let ents = [ Entity (toSqlKey n) (mkAudit ("user:bob#" <> T.pack (show n)) "update") | n <- [1 .. 12 :: Int64] ]
                trail = userAuditTrail "bob" ents
            length trail `shouldBe` 10
        it "builds the ref key prefix of a user" $
            userRefKey (mkUser "bob") `shouldBe` "user:bob#"
