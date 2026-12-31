{-# LANGUAGE OverloadedStrings #-}
-- | The pure parts of the shared role pages: the role
-- list rows (sorting, member/grant counts), the pattern-flags text of a
-- role, the create-form name validation, the creation record and the
-- edit application - asserted without a running site.
module WebRolesSpec (spec) where

import Data.Int (Int64)
import Data.Text (Text)
import Data.Time.Calendar (fromGregorian)
import Data.Time.Clock (UTCTime (..))
import Database.Persist (Entity (..))
import Database.Persist.Sqlite (fromSqlKey, toSqlKey)
import Test.Hspec

import qualified AuthModel
import Userauth.Web.Roles
    ( RoleEditForm (..)
    , RoleForm (..)
    , RoleRow (..)
    , applyRoleEdit
    , clearedFlagsRole
    , mkRoleRows
    , newRoleRecord
    , roleFlagsText
    , validateRoleName
    )

testTime :: UTCTime
testTime = UTCTime (fromGregorian 2026 10 18) 0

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

mkMembership :: Int64 -> Int64 -> AuthModel.UserRole
mkMembership uid rid = AuthModel.UserRole
    { AuthModel.userRoleUserId = toSqlKey uid
    , AuthModel.userRoleRoleId = toSqlKey rid
    , AuthModel.userRoleCreatedAt = testTime
    }

mkGrant :: Maybe Int64 -> Int64 -> AuthModel.AuthGrant
mkGrant mUserKey rid = AuthModel.AuthGrant
    { AuthModel.authGrantUserId = toSqlKey <$> mUserKey
    , AuthModel.authGrantRoleId = Just (toSqlKey rid)
    , AuthModel.authGrantEntity = "User"
    , AuthModel.authGrantScope = "table"
    , AuthModel.authGrantRowKey = Nothing
    , AuthModel.authGrantCanRead = True
    , AuthModel.authGrantCanWrite = False
    , AuthModel.authGrantCreatedAt = testTime
    }

mkRoleForm :: Text -> RoleForm
mkRoleForm name = RoleForm
    { rfName = name
    , rfDescription = Just "d"
    , rfReadAll = True
    , rfWriteAll = False
    , rfSelfRead = True
    , rfSelfWrite = False
    }

spec :: Spec
spec = describe "Userauth.Web.Roles (pure parts)" $ do
    describe "mkRoleRows" $ do
        it "sorts the roles by name and counts members and grants per role" $ do
            let roles =
                    [ Entity (toSqlKey 2) (mkRole "viewer")
                    , Entity (toSqlKey 1) (mkRole "admin")
                    ]
                members =
                    [ Entity (toSqlKey 10) (mkMembership 5 1)
                    , Entity (toSqlKey 11) (mkMembership 6 1)
                    , Entity (toSqlKey 12) (mkMembership 5 2)
                    ]
                grants =
                    [ Entity (toSqlKey 20) (mkGrant Nothing 1)
                    , -- a direct user grant: not counted as a role grant
                      Entity (toSqlKey 21) (mkGrant Nothing 1)
                        { AuthModel.authGrantUserId = Just (toSqlKey 99)
                        , AuthModel.authGrantRoleId = Nothing
                        }
                    ]
                rows = mkRoleRows roles members grants
            map (AuthModel.roleName . entityVal . rrEnt) rows
                `shouldBe` ["admin", "viewer"]
            map rrMembers rows `shouldBe` [2, 1]
            map rrGrants rows `shouldBe` [1, 0]
        it "is empty without roles" $
            mkRoleRows [] [] [] `shouldBe` []
    describe "roleFlagsText" $ do
        it "lists every set flag in the fixed order" $ do
            let r = (mkRole "admin")
                    { AuthModel.roleReadAll = True
                    , AuthModel.roleWriteAll = True
                    , AuthModel.roleSelfRead = True
                    , AuthModel.roleSelfWrite = True
                    }
            roleFlagsText r `shouldBe` "readAll,writeAll,selfRead,selfWrite"
        it "lists only the set flag" $
            roleFlagsText (mkRole "x"){AuthModel.roleSelfWrite = True}
                `shouldBe` "selfWrite"
        it "is empty when no flag is set" $
            roleFlagsText (mkRole "x") `shouldBe` ""
    describe "validateRoleName" $ do
        it "strips the name and accepts it" $
            validateRoleName "  admin  " `shouldBe` Right "admin"
        it "rejects an empty (or blank) name" $ do
            validateRoleName "" `shouldBe` Left "The name must not be empty"
            validateRoleName "   " `shouldBe` Left "The name must not be empty"
    describe "newRoleRecord" $ do
        it "builds the role to create: stripped name, the form's flags, the request time" $ do
            let r = newRoleRecord testTime (mkRoleForm "  newrole ")
            AuthModel.roleName r `shouldBe` "newrole"
            AuthModel.roleDescription r `shouldBe` Just "d"
            AuthModel.roleReadAll r `shouldBe` True
            AuthModel.roleWriteAll r `shouldBe` False
            AuthModel.roleSelfRead r `shouldBe` True
            AuthModel.roleSelfWrite r `shouldBe` False
            AuthModel.roleCreatedAt r `shouldBe` testTime
            AuthModel.roleUpdatedAt r `shouldBe` testTime
    describe "clearedFlagsRole" $ do
        it "clears the four pattern flags and changes nothing else" $ do
            let r = (mkRole "admin")
                    { AuthModel.roleDescription = Just "d"
                    , AuthModel.roleReadAll = True
                    , AuthModel.roleWriteAll = True
                    , AuthModel.roleSelfRead = True
                    , AuthModel.roleSelfWrite = True
                    }
                c = clearedFlagsRole r
            AuthModel.roleReadAll c `shouldBe` False
            AuthModel.roleWriteAll c `shouldBe` False
            AuthModel.roleSelfRead c `shouldBe` False
            AuthModel.roleSelfWrite c `shouldBe` False
            AuthModel.roleName c `shouldBe` "admin"
            AuthModel.roleDescription c `shouldBe` Just "d"
            AuthModel.roleCreatedAt c `shouldBe` testTime
    describe "applyRoleEdit" $ do
        it "applies description and flags, keeps name and timestamps" $ do
            let old = (mkRole "admin"){AuthModel.roleDescription = Just "old"}
                form = RoleEditForm
                    { refDescription = Just "new"
                    , refReadAll = True
                    , refWriteAll = True
                    , refSelfRead = False
                    , refSelfWrite = False
                    }
                new = applyRoleEdit old form
            AuthModel.roleName new `shouldBe` "admin"
            AuthModel.roleDescription new `shouldBe` Just "new"
            AuthModel.roleReadAll new `shouldBe` True
            AuthModel.roleWriteAll new `shouldBe` True
            AuthModel.roleSelfRead new `shouldBe` False
            AuthModel.roleSelfWrite new `shouldBe` False
            AuthModel.roleCreatedAt new `shouldBe` AuthModel.roleCreatedAt old
            AuthModel.roleUpdatedAt new `shouldBe` AuthModel.roleUpdatedAt old
        it "can clear the description" $ do
            let old = (mkRole "admin"){AuthModel.roleDescription = Just "old"}
                form = RoleEditForm Nothing False False False False
            AuthModel.roleDescription (applyRoleEdit old form) `shouldBe` Nothing
    describe "role keys" $
        it "round-trips through the SQL key" $
            fromSqlKey (toSqlKey 42 :: AuthModel.RoleId) `shouldBe` 42
