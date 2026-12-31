{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
-- | Group management: the @Db.Groups@ seam, exercised
-- against a temp sqlite database exactly the way @SubjectSpec@ exercises
-- @Db.Users@ \/ @Db.Roles@. Admin-only enforcement of these functions is
-- the handler gate of the host application; what is tested here is the library
-- contract: validation, the audit trail, the authorization chokepoint and
-- the documented cascade rule of 'Db.Groups.removeGroup' (the memberships
-- die with the group; the users are untouched).
module GroupsSpec (spec) where

import qualified Db.Versioned
import Control.Exception (try)
import Control.Monad.IO.Class (MonadIO)
import Data.Maybe (isJust, isNothing)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Time.Calendar (fromGregorian)
import Data.Time.Clock (UTCTime (..))
import Database.Persist
import Database.Persist.Sql (SqlPersistT, runMigration)
import Database.Persist.Sqlite (runSqlite, toSqlKey)
import Test.Hspec

import qualified AuthModel
import AuthError (AuthError (..))
import qualified Db.Groups
import qualified Db.Users

testTime :: UTCTime
testTime = UTCTime (fromGregorian 2026 10 20) 0

migrateAll' :: MonadIO m => SqlPersistT m ()
migrateAll' = runMigration AuthModel.migrateAll

-- | A fresh user with no roles and no grants.
plainUser :: MonadIO m => Text -> SqlPersistT m AuthModel.UserId
plainUser ident = do
    r <- Db.Users.createUser (Db.Versioned.AuditCtx Nothing testTime Nothing) "test" Db.Users.NewUser
        { Db.Users.nuIdent = ident
        , Db.Users.nuDisplayName = ident
        , Db.Users.nuSubjects = []
        , Db.Users.nuPasswordHash = Nothing
        , Db.Users.nuTotpSecret = Nothing
        , Db.Users.nuMustChangePassword = False
        , Db.Users.nuTotpExempt = False
        }
    case r of
        Right uid -> pure uid
        Left e -> error ("plainUser: " ++ T.unpack e)

leftText :: Either Text a -> Text
leftText (Left t) = t
leftText (Right _) = ""

spec :: Spec
spec = describe "Db.Groups" $ do
    it "createGroup accepts a fresh name, rejects empty and duplicate ones" $ do
        (first, dup, empty) <- runSqlite ":memory:" $ do
            migrateAll'
            r1 <- Db.Groups.createGroup (Db.Versioned.AuditCtx Nothing testTime Nothing) "editors"
            r2 <- Db.Groups.createGroup (Db.Versioned.AuditCtx Nothing testTime Nothing) "editors"
            r3 <- Db.Groups.createGroup (Db.Versioned.AuditCtx Nothing testTime Nothing) ""
            pure (fmap (const ()) r1, leftText r2, leftText r3)
        first `shouldBe` Right ()
        T.isInfixOf "already exists" dup `shouldBe` True
        T.isInfixOf "must not be empty" empty `shouldBe` True

    it "createGroup writes an audit entry, getGroupByName finds the row" $ do
        (found, audits) <- runSqlite ":memory:" $ do
            migrateAll'
            _ <- Db.Groups.createGroup (Db.Versioned.AuditCtx Nothing testTime Nothing) "editors"
            found <- Db.Groups.getGroupByName "editors"
            audits <- selectList
                [ AuthModel.AuditEntryEntity ==. "Group"
                , AuthModel.AuditEntryAction ==. "create"
                ]
                []
            pure (isJust found, length audits)
        found `shouldBe` True
        audits `shouldBe` 1

    it "renameGroup renames, rejects duplicate names and unknown groups" $ do
        (renamed, dup, unknown) <- runSqlite ":memory:" $ do
            migrateAll'
            Right g <- Db.Groups.createGroup (Db.Versioned.AuditCtx Nothing testTime Nothing) "editors"
            Right _ <- Db.Groups.createGroup (Db.Versioned.AuditCtx Nothing testTime Nothing) "admins"
            r1 <- Db.Groups.renameGroup (Db.Versioned.AuditCtx Nothing testTime Nothing) g "visitors"
            r2 <- Db.Groups.renameGroup (Db.Versioned.AuditCtx Nothing testTime Nothing) g "admins"
            r3 <- Db.Groups.renameGroup (Db.Versioned.AuditCtx Nothing testTime Nothing) (toSqlKey 999) "whatever"
            pure (fmap (const ()) r1, leftText r2, leftText r3)
        renamed `shouldBe` Right ()
        T.isInfixOf "already exists" dup `shouldBe` True
        T.isInfixOf "unknown group" unknown `shouldBe` True

    it "addGroupMember rejects duplicates and unknown users/groups" $ do
        (ok, dup, unknownUser, unknownGroup) <- runSqlite ":memory:" $ do
            migrateAll'
            uid <- plainUser "shop1"
            Right g <- Db.Groups.createGroup (Db.Versioned.AuditCtx Nothing testTime Nothing) "editors"
            r1 <- Db.Groups.addGroupMember (Db.Versioned.AuditCtx Nothing testTime Nothing) uid g
            r2 <- Db.Groups.addGroupMember (Db.Versioned.AuditCtx Nothing testTime Nothing) uid g
            r3 <- Db.Groups.addGroupMember (Db.Versioned.AuditCtx Nothing testTime Nothing) (toSqlKey 999) g
            r4 <- Db.Groups.addGroupMember (Db.Versioned.AuditCtx Nothing testTime Nothing) uid (toSqlKey 999)
            pure
                ( fmap (const ()) r1
                , leftText r2
                , leftText r3
                , leftText r4
                )
        ok `shouldBe` Right ()
        T.isInfixOf "already a member" dup `shouldBe` True
        T.isInfixOf "unknown user" unknownUser `shouldBe` True
        T.isInfixOf "unknown group" unknownGroup `shouldBe` True

    it "memberships are listed per group and per user; removeGroupMember removes them" $ do
        (memberNames, groupNames, afterRemove) <- runSqlite ":memory:" $ do
            migrateAll'
            uid1 <- plainUser "shop1"
            uid2 <- plainUser "shop2"
            Right editors <- Db.Groups.createGroup (Db.Versioned.AuditCtx Nothing testTime Nothing) "editors"
            Right _ <- Db.Groups.createGroup (Db.Versioned.AuditCtx Nothing testTime Nothing) "admins"
            _ <- Db.Groups.addGroupMember (Db.Versioned.AuditCtx Nothing testTime Nothing) uid1 editors
            _ <- Db.Groups.addGroupMember (Db.Versioned.AuditCtx Nothing testTime Nothing) uid2 editors
            members <- Db.Groups.groupMembers editors
            users <- mapM (get . AuthModel.userGroupUserId . entityVal) members
            let memberNames = [AuthModel.userIdent u | Just u <- users]
            groups <- Db.Groups.groupsOfUser uid1
            let groupNames = map (AuthModel.groupName . entityVal) groups
            _ <- Db.Groups.removeGroupMember (Db.Versioned.AuditCtx Nothing testTime Nothing) uid1 editors
            afterRemove <- Db.Groups.groupsOfUser uid1
            pure (memberNames, groupNames, length afterRemove)
        memberNames `shouldBe` ["shop1", "shop2"]
        groupNames `shouldBe` ["editors"]
        afterRemove `shouldBe` 0

    it "removeGroup deletes the group AND its memberships, never the users (the cascade rule)" $ do
        (gone, result, memberRowsLeft, userAlive, nameReused) <- runSqlite ":memory:" $ do
            migrateAll'
            uid <- plainUser "shop1"
            Right g <- Db.Groups.createGroup (Db.Versioned.AuditCtx Nothing testTime Nothing) "editors"
            _ <- Db.Groups.addGroupMember (Db.Versioned.AuditCtx Nothing testTime Nothing) uid g
            result <- Db.Groups.removeGroup (Db.Versioned.AuditCtx Nothing testTime Nothing) g
            gone <- Db.Groups.getGroupByName "editors"
            memberRowsLeft <- length <$> selectList [AuthModel.UserGroupGroupId ==. g] []
            userAlive <- get uid
            -- the name is free again after the cascade
            nameReused <- Db.Groups.createGroup (Db.Versioned.AuditCtx Nothing testTime Nothing) "editors"
            pure (isNothing gone, fmap (const ()) result, memberRowsLeft, isJust userAlive, fmap (const ()) nameReused)
        gone `shouldBe` True
        result `shouldBe` Right ()
        memberRowsLeft `shouldBe` 0
        userAlive `shouldBe` True
        nameReused `shouldBe` Right ()

    it "deleting a user removes their memberships (the user side of the cascade)" $ do
        memberships <- runSqlite ":memory:" $ do
            migrateAll'
            uid <- plainUser "shop1"
            Right g <- Db.Groups.createGroup (Db.Versioned.AuditCtx Nothing testTime Nothing) "editors"
            _ <- Db.Groups.addGroupMember (Db.Versioned.AuditCtx Nothing testTime Nothing) uid g
            Right _ <- Db.Users.deleteUser (Db.Versioned.AuditCtx Nothing testTime Nothing) uid
            length <$> selectList [AuthModel.UserGroupUserId ==. uid] []
        memberships `shouldBe` 0

    it "a non-privileged actor is denied; admin-only enforcement is layered on top" $ do
        r <- try (runSqlite ":memory:" $ do
            migrateAll'
            _ <- Db.Users.ensureSeedUser testTime
            uid <- plainUser "shop1"
            _ <- Db.Groups.createGroup (Db.Versioned.AuditCtx (Just uid) testTime Nothing) "editors"
            pure ()) :: IO (Either AuthError ())
        case r of
            Left (ErrNotAuthorized _) -> pure ()
            _ -> expectationFailure ("expected ErrNotAuthorized, got " ++ show r)

    it "an admin actor may manage groups" $ do
        ok <- runSqlite ":memory:" $ do
            migrateAll'
            sys <- Db.Users.ensureSeedUser testTime
            r <- Db.Groups.createGroup (Db.Versioned.AuditCtx (Just sys) testTime Nothing) "editors"
            pure (fmap (const ()) r)
        ok `shouldBe` Right ()
