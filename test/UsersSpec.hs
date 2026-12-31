{-# LANGUAGE OverloadedStrings #-}
-- | The pure parts of "Userauth.Web.Users": the row
-- assembly of the users list (sorting by ident, role names per user), the
-- per-column state texts of the list (login/TOTP/setup), the role option
-- list of the create form and the creation-form validators - asserted
-- without a running site.
module UsersSpec (spec) where

import Data.Int (Int64)
import Data.Text (Text)
import Data.Time.Calendar (fromGregorian)
import Data.Time.Clock (UTCTime (..))
import Database.Persist (Entity (..))
import Database.Persist.Sqlite (toSqlKey)
import Test.Hspec

import qualified AuthModel
import qualified DbAuth
import Web.Context (RequestContext, mkContext)
import Web.Validation (ValidationError (..), validateWith)
import Userauth.Web.Users
    ( UserNewFormData (..)
    , UserRow (..)
    , loginState
    , mkUserRows
    , roleNameOf
    , roleOptions
    , setupState
    , totpState
    , userNewValidators
    )

testTime :: UTCTime
testTime = UTCTime (fromGregorian 2026 10 18) 0

mkUser :: Text -> Text -> Maybe Text -> Maybe Text -> Bool -> Bool -> AuthModel.User
mkUser ident display mhash msecret mustChange exempt = AuthModel.User
    { AuthModel.userIdent = ident
    , AuthModel.userDisplayName = display
    , AuthModel.userPasswordHash = mhash
    , AuthModel.userTotpSecret = msecret
    , AuthModel.userTotpLastStep = Nothing
    , AuthModel.userTotpPendingSecret = Nothing
    , AuthModel.userMustChangePassword = mustChange
    , AuthModel.userTotpExempt = exempt
    , AuthModel.userCreatedAt = testTime
    }

mkRole :: Text -> AuthModel.Role
mkRole name = AuthModel.Role
    { AuthModel.roleName = name
    , AuthModel.roleDescription = Nothing
    , AuthModel.roleReadAll = False
    , AuthModel.roleWriteAll = False
    , AuthModel.roleSelfRead = False
    , AuthModel.roleSelfWrite = False
    , AuthModel.roleCreatedAt = testTime
    , AuthModel.roleUpdatedAt = testTime
    }

mkMember :: Int64 -> Int64 -> AuthModel.UserRole
mkMember uid rid = AuthModel.UserRole
    { AuthModel.userRoleUserId = toSqlKey uid
    , AuthModel.userRoleRoleId = toSqlKey rid
    , AuthModel.userRoleCreatedAt = testTime
    }

-- | A request context whose actor carries the given grants.
mkCtx :: [DbAuth.Grant] -> RequestContext
mkCtx grants = mkContext DbAuth.Actor
    { DbAuth.actorUserId = toSqlKey 1
    , DbAuth.actorDisplayName = "Admin"
    , DbAuth.actorSubjects = mempty
    , DbAuth.actorGroupIds = mempty
    , DbAuth.actorRoles = []
    , DbAuth.actorGrants = grants
    , DbAuth.actorRegistry = DbAuth.writePathRegistry
    } "127.0.0.1" testTime

-- | The admin wildcard: read+write on every entity, table scope.
wildcard :: DbAuth.Grant
wildcard = DbAuth.Grant "*" DbAuth.TableScope True True

mkForm :: Text -> UserNewFormData
mkForm ident = UserNewFormData
    { unfIdent' = ident
    , unfDisplay' = "Display"
    , unfPassword' = "pw"
    , unfSubject' = Nothing
    , unfRoles' = Nothing
    }

spec :: Spec
spec = describe "Userauth.Web.Users (pure parts)" $ do
    describe "mkUserRows" $ do
        it "sorts the users by ident and attaches their role names" $ do
            let users =
                    [ Entity (toSqlKey 2) (mkUser "bob" "Bob" Nothing Nothing False True)
                    , Entity (toSqlKey 1) (mkUser "alice" "Alice" (Just "h") Nothing True False)
                    ]
                roles =
                    [ Entity (toSqlKey 1) (mkRole "admin")
                    , Entity (toSqlKey 2) (mkRole "viewer")
                    ]
                members =
                    [ Entity (toSqlKey 10) (mkMember 1 2)
                    , Entity (toSqlKey 11) (mkMember 1 1)
                    ]
                rows = mkUserRows users roles members
            map (AuthModel.userIdent . entityVal . urEnt) rows `shouldBe` ["alice", "bob"]
            map urRoles rows `shouldBe` [["viewer", "admin"], []]
        it "gives users without memberships an empty role list" $ do
            let rows = mkUserRows [Entity (toSqlKey 5) (mkUser "solo" "Solo" Nothing Nothing False True)] [] []
            map urRoles rows `shouldBe` [[]]
    describe "roleNameOf" $ do
        it "returns the role name for a known key" $
            roleNameOf [Entity (toSqlKey 3) (mkRole "admin")] (toSqlKey 3) `shouldBe` "admin"
        it "falls back to the row key for an unknown role" $
            roleNameOf [] (toSqlKey 99) `shouldBe` "99"
    describe "roleOptions" $ do
        it "sorts the options by label" $ do
            let opts = roleOptions [Entity (toSqlKey 2) (mkRole "viewer"), Entity (toSqlKey 1) (mkRole "admin")]
            map fst opts `shouldBe` ["admin", "viewer"]
            map snd opts `shouldBe` [toSqlKey 1, toSqlKey 2]
    describe "the state columns of the users list" $ do
        it "loginState is enabled iff a password hash is set" $ do
            loginState (mkUser "a" "A" (Just "h") Nothing False False) `shouldBe` "enabled"
            loginState (mkUser "a" "A" Nothing Nothing False True) `shouldBe` "disabled"
        it "totpState is enabled / exempt / off" $ do
            totpState (mkUser "a" "A" Nothing (Just "s") False False) `shouldBe` "enabled"
            totpState (mkUser "a" "A" Nothing Nothing False True) `shouldBe` "exempt"
            totpState (mkUser "a" "A" Nothing Nothing False False) `shouldBe` "off"
        it "setupState is must change password / totp missing / ok" $ do
            setupState (mkUser "a" "A" (Just "h") Nothing True False) `shouldBe` "must change password"
            setupState (mkUser "a" "A" (Just "h") Nothing False False) `shouldBe` "totp missing"
            setupState (mkUser "a" "A" (Just "h") (Just "s") False False) `shouldBe` "ok"
            setupState (mkUser "a" "A" (Just "h") Nothing False True) `shouldBe` "ok"
    describe "userNewValidators" $ do
        it "accepts a valid form for an actor with User and UserRole write" $
            case validateWith userNewValidators (mkCtx [wildcard]) (mkForm "newbie") of
                Right _ -> pure ()
                Left (ValidationError e) -> expectationFailure (show e)
        it "rejects an empty ident even with full grants" $
            case validateWith userNewValidators (mkCtx [wildcard]) (mkForm "   ") of
                Left _ -> pure ()
                Right _ -> expectationFailure "an empty ident was accepted"
        it "rejects an actor without User write" $
            case validateWith userNewValidators (mkCtx []) (mkForm "newbie") of
                Left (ValidationError e) -> e `shouldBe` "You do not have permission to write User"
                Right _ -> expectationFailure "creation without permission was accepted"
