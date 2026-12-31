{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
-- | The DB side of the access decision (ADR-0001): the
-- precedence integrated into 'DbAuth'\'s row-access checks and the chmod\/
-- chown\/chgrp rights. The dummy participating entities of
-- \"UnixPermDocs\" are exercised against a temp sqlite database exactly
-- the way an application uses the library: actors loaded with
-- 'DbAuth.loadActor', rows fetched with 'DbAuth.fetchByKey' \/
-- 'DbAuth.fetchList', modes managed with 'Db.UnixPerm'. The pure core of
-- every rule asserted here is covered (pure) by \"UnixDecisionSpec\".
module UnixAccessSpec (spec) where

import qualified Db.Versioned
import Control.Monad (forM_)
import Control.Monad.IO.Class (MonadIO)
import Data.Proxy (Proxy (..))
import qualified Data.Map as M
import Data.Text (Text)
import qualified Data.Text as T
import Data.Time.Calendar (fromGregorian)
import Data.Time.Clock (UTCTime (..))
import Data.Word (Word8)
import Database.Persist
import Database.Persist.Sql (SqlPersistT)
import Database.Persist.Sqlite (runSqlite, toSqlKey)
import Test.Hspec

import AuthModel (UserId)
import qualified AuthModel
import qualified Db.Groups
import qualified Db.Roles
import qualified Db.Users
import qualified DbAuth
import qualified Db.UnixPerm
import qualified UnixPerm
import UnixPermDocs
    ( DummyDoc (..)
    , DummyDocId
    , OwnerlessDoc (..)
    , OwnerlessDocId
    , migrateDummyAll
    )

testTime :: UTCTime
testTime = UTCTime (fromGregorian 2026 10 20) 0

-- | The application's registry: the library's entities plus the dummy
-- participating ones (self scope is meaningful on them: it resolves
-- against the Unix owner).
registry :: DbAuth.AuthRegistry
registry = DbAuth.AuthRegistry
    { DbAuth.registryKnownEntities = DbAuth.libraryEntities ++ ["DummyDoc", "OwnerlessDoc"]
    , DbAuth.registrySelfCapableEntities = ["DummyDoc", "OwnerlessDoc"]
    }

-- | A fresh user with no roles and no grants (the \"plainUser\" of
-- \"GroupsSpec\").
plainUser :: MonadIO m => Text -> SqlPersistT m UserId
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

-- | A user holding a writeAll admin role.
adminUser :: MonadIO m => Text -> SqlPersistT m UserId
adminUser ident = do
    uid <- plainUser ident
    r <- Db.Roles.createRole (Db.Versioned.AuditCtx Nothing testTime Nothing) "admins" Nothing False True False False
    case r of
        Left e -> error ("adminUser: " ++ T.unpack e)
        Right rid -> do
            _ <- Db.Roles.assignRole (Db.Versioned.AuditCtx Nothing testTime Nothing) uid rid
            pure uid

-- | A group with the given members.
seedGroup :: MonadIO m => Text -> [UserId] -> SqlPersistT m AuthModel.GroupId
seedGroup name members = do
    r <- Db.Groups.createGroup (Db.Versioned.AuditCtx Nothing testTime Nothing) name
    gid <- case r of
        Left e -> error ("seedGroup: " ++ T.unpack e)
        Right g -> pure g
    forM_ members $ \u -> do
        r' <- Db.Groups.addGroupMember (Db.Versioned.AuditCtx Nothing testTime Nothing) u gid
        case r' of
            Left e -> error ("seedGroup member: " ++ T.unpack e)
            Right _ -> pure ()
    pure gid

-- | A participating doc row with explicit Unix columns.
seedDoc :: MonadIO m => Maybe UserId -> Word8 -> Word8 -> Text -> SqlPersistT m DummyDocId
seedDoc mowner om otm name =
    insert DummyDoc
        { dummyDocOwnerUserId = mowner
        , dummyDocOwnerMode = om
        , dummyDocOthersMode = otm
        , dummyDocName = name
        }

-- | An ownerless participating row.
seedOwnerless :: MonadIO m => Word8 -> Word8 -> Text -> SqlPersistT m OwnerlessDocId
seedOwnerless om otm name =
    insert OwnerlessDoc
        { ownerlessDocOwnerMode = om
        , ownerlessDocOthersMode = otm
        , ownerlessDocName = name
        }

-- | Give a group a mode on a doc, the way an application does: through
-- the chgrp helper, as the owner.
groupPerm :: MonadIO m => DummyDocId -> UserId -> AuthModel.GroupId -> Word8 -> SqlPersistT m ()
groupPerm did owner gid mode = do
    r <- Db.UnixPerm.setRowGroupPerm (Db.Versioned.AuditCtx (Just owner) testTime Nothing) did gid mode
    case r of
        Left e -> error ("groupPerm: " ++ T.unpack e)
        Right _ -> pure ()

leftText :: Either Text a -> Text
leftText (Left t) = t
leftText (Right _) = ""

-- | The actor of a user, loaded the way the application loads it.
actorOf :: MonadIO m => UserId -> SqlPersistT m DbAuth.Actor
actorOf = DbAuth.loadActor registry

-- | Whether the actor may read the doc row (the row-access chokepoint).
canReadDoc :: MonadIO m => DbAuth.Actor -> DummyDocId -> SqlPersistT m Bool
canReadDoc actor did = do
    m <- DbAuth.fetchByKey (Proxy :: Proxy DummyDoc) actor did
    pure (maybe False (const True) m)

spec :: Spec
spec = describe "the access decision against the database" $ do
    describe "the row-access checks consult the Unix layer" $ do
        it "the owner reads through the owner mode; nobody else does" $ do
            (ownerSees, otherSees) <- runSqlite ":memory:" $ do
                migrateDummyAll
                u1 <- plainUser "u1"
                u2 <- plainUser "u2"
                did <- seedDoc (Just u1) 4 0 "doc"
                a1 <- actorOf u1
                a2 <- actorOf u2
                (,) <$> canReadDoc a1 did <*> canReadDoc a2 did
            ownerSees `shouldBe` True
            otherSees `shouldBe` False

        it "a group member gets the union of its groups' entries" $ do
            (both, writeDenied) <- runSqlite ":memory:" $ do
                migrateDummyAll
                uOwner <- plainUser "owner"
                uMember <- plainUser "member"
                uOutsider <- plainUser "outsider"
                g1 <- seedGroup "readers" [uMember]
                g2 <- seedGroup "writers" [uMember]
                did <- seedDoc (Just uOwner) 0 0 "doc"
                groupPerm did uOwner g1 4
                groupPerm did uOwner g2 2
                -- the union is 6: the member reads AND writes, the
                -- outsider does neither
                am <- actorOf uMember
                ao <- actorOf uOutsider
                row <- maybe (error "seeded doc missing") id <$> get did
                let t = DbAuth.targetForSaved (Proxy :: Proxy DummyDoc) did row
                facts <- DbAuth.unixFactsOf (Proxy :: Proxy DummyDoc) did row
                let memberWrite = DbAuth.canUnix am UnixPerm.PermWrite t facts
                    outsiderRead = DbAuth.canUnix ao UnixPerm.PermRead t facts
                pure (memberWrite, outsiderRead)
            both `shouldBe` True
            writeDenied `shouldBe` False

        it "the others mode applies with no owner and no group match" $ do
            (sees, ownerModeIgnored) <- runSqlite ":memory:" $ do
                migrateDummyAll
                u1 <- plainUser "u1"
                u2 <- plainUser "u2"
                did <- seedDoc (Just u1) 0 4 "doc"
                a2 <- actorOf u2
                (,) <$> canReadDoc a2 did
                    <*> do
                        -- the owner with owner mode 0 does not read
                        -- through anybody else's bits
                        a1 <- actorOf u1
                        canReadDoc a1 did
            sees `shouldBe` True
            ownerModeIgnored `shouldBe` False

        it "an ownerless row skips the owner step: group and others apply" $ do
            (memberSees, othersSee, nobodySees) <- runSqlite ":memory:" $ do
                migrateDummyAll
                uMember <- plainUser "member"
                uOutsider <- plainUser "outsider"
                admin <- adminUser "admin"
                did1 <- seedOwnerless 6 4 "group-row"
                did2 <- seedOwnerless 0 4 "others-row"
                did3 <- seedOwnerless 0 0 "closed-row"
                g <- seedGroup "readers" [uMember]
                -- an ownerless row has no owner: only an admin can manage
                -- its group entries
                r <- Db.UnixPerm.setRowGroupPerm (Db.Versioned.AuditCtx (Just admin) testTime Nothing) did1 g 4
                case r of
                    Left e -> error ("ownerless chgrp: " ++ T.unpack e)
                    Right _ -> pure ()
                am <- actorOf uMember
                ao <- actorOf uOutsider
                (,,)
                    <$> canReadOwnerless am did1
                    <*> canReadOwnerless ao did2
                    <*> canReadOwnerless ao did3
            memberSees `shouldBe` True
            othersSee `shouldBe` True
            nobodySees `shouldBe` False

        it "fetchList filters the rows the Unix layer denies" $ do
            visibleNames <- runSqlite ":memory:" $ do
                migrateDummyAll
                u1 <- plainUser "u1"
                u2 <- plainUser "u2"
                _ <- seedDoc (Just u1) 4 0 "mine"
                _ <- seedDoc (Just u2) 4 0 "theirs"
                a1 <- actorOf u1
                ents <- DbAuth.fetchList (Proxy :: Proxy DummyDoc) a1 [] []
                pure (map (dummyDocName . entityVal) ents)
            visibleNames `shouldBe` ["mine"]

    describe "the precedence against the database" $ do
        it "a Grant overrides the Unix model (Unix never overrides a Grant)" $ do
            (grantSees, noGrantSees) <- runSqlite ":memory:" $ do
                migrateDummyAll
                u1 <- plainUser "u1"
                u2 <- plainUser "u2"
                u3 <- plainUser "u3"
                did <- seedDoc (Just u1) 0 0 "doc"
                _ <- Db.Roles.createGrant
                    registry (Db.Versioned.AuditCtx Nothing testTime Nothing)
                    (Db.Roles.GranteeUser u2) "DummyDoc" DbAuth.TableScope True False
                a2 <- actorOf u2
                a3 <- actorOf u3
                (,) <$> canReadDoc a2 did <*> canReadDoc a3 did
            grantSees `shouldBe` True
            noGrantSees `shouldBe` False

        it "a self-scope Grant resolves against the Unix owner" $ do
            (ownSees, otherSees) <- runSqlite ":memory:" $ do
                migrateDummyAll
                _u1 <- plainUser "u1"
                u2 <- plainUser "u2"
                u3 <- plainUser "u3"
                did1 <- seedDoc (Just u2) 0 0 "owned by u2"
                did2 <- seedDoc (Just u3) 0 0 "owned by u3"
                -- a self-scope read grant, no UserSubject links at all
                _ <- Db.Roles.createGrant
                    registry (Db.Versioned.AuditCtx Nothing testTime Nothing)
                    (Db.Roles.GranteeUser u2) "DummyDoc" DbAuth.SelfScope True False
                a2 <- actorOf u2
                (,) <$> canReadDoc a2 did1 <*> canReadDoc a2 did2
            ownSees `shouldBe` True
            otherSees `shouldBe` False

        it "a writeAll admin passes through the admin step" $ do
            (adminSees, plainSees) <- runSqlite ":memory:" $ do
                migrateDummyAll
                u1 <- plainUser "u1"
                admin <- adminUser "admin"
                did <- seedDoc (Just u1) 0 0 "doc"
                aa <- actorOf admin
                a1 <- actorOf u1
                (,) <$> canReadDoc aa did <*> canReadDoc a1 did
            adminSees `shouldBe` True
            plainSees `shouldBe` False

    describe "chmod / chown / chgrp" $ do
        it "the owner chmods; a stranger cannot; a writeAll admin can" $ do
            (ownerR, strangerR, adminR, modes) <- runSqlite ":memory:" $ do
                migrateDummyAll
                u1 <- plainUser "u1"
                u2 <- plainUser "u2"
                admin <- adminUser "admin"
                did <- seedDoc (Just u1) 0 0 "doc"
                r1 <- Db.UnixPerm.chmod (Db.Versioned.AuditCtx (Just u1) testTime Nothing) did 6 4
                r2 <- Db.UnixPerm.chmod (Db.Versioned.AuditCtx (Just u2) testTime Nothing) did 7 7
                r3 <- Db.UnixPerm.chmod (Db.Versioned.AuditCtx (Just admin) testTime Nothing) did 6 0
                row <- maybe (error "seeded doc missing") id <$> get did
                pure (either (const False) (const True) r1, leftText r2, either (const False) (const True) r3, (dummyDocOwnerMode row, dummyDocOthersMode row))
            ownerR `shouldBe` True
            strangerR `shouldBe` "not authorized: chmod rights belong to the row owner and the admins"
            adminR `shouldBe` True
            modes `shouldBe` (6, 0 :: Word8)

        it "chmod validates the reserved upper nibble and the row" $ do
            (badMode, badOthers, unknownRow) <- runSqlite ":memory:" $ do
                migrateDummyAll
                u1 <- plainUser "u1"
                did <- seedDoc (Just u1) 0 0 "doc"
                r1 <- Db.UnixPerm.chmod (Db.Versioned.AuditCtx (Just u1) testTime Nothing) did 8 0
                r2 <- Db.UnixPerm.chmod (Db.Versioned.AuditCtx (Just u1) testTime Nothing) did 0 240
                r3 <- Db.UnixPerm.chmod (Db.Versioned.AuditCtx (Just u1) testTime Nothing) (toSqlKey 999 :: DummyDocId) 6 0
                pure (leftText r1, leftText r2, leftText r3)
            badMode `shouldBe` "the mode byte's upper nibble is reserved"
            badOthers `shouldBe` "the mode byte's upper nibble is reserved"
            unknownRow `shouldBe` "unknown row"

        it "chown moves the ownership (and with it the chmod rights)" $ do
            (chownR, newOwnerChmodR, oldOwnerChmodR, unknownUser, ownerless) <- runSqlite ":memory:" $ do
                migrateDummyAll
                u1 <- plainUser "u1"
                u2 <- plainUser "u2"
                admin <- adminUser "admin"
                did <- seedDoc (Just u1) 0 0 "doc"
                rid <- seedOwnerless 6 0 "ownerless"
                r1 <- Db.UnixPerm.chown (Db.Versioned.AuditCtx (Just u1) testTime Nothing) did u2
                r2 <- Db.UnixPerm.chmod (Db.Versioned.AuditCtx (Just u2) testTime Nothing) did 4 0
                r3 <- Db.UnixPerm.chmod (Db.Versioned.AuditCtx (Just u1) testTime Nothing) did 7 7
                r4 <- Db.UnixPerm.chown (Db.Versioned.AuditCtx (Just u2) testTime Nothing) did (toSqlKey 999 :: UserId)
                -- an admin reaches the ownerless-column error (rights
                -- come first: an unauthorized caller learns nothing)
                r5 <- Db.UnixPerm.chown (Db.Versioned.AuditCtx (Just admin) testTime Nothing) rid u1
                pure
                    ( either (const False) (const True) r1
                    , either (const False) (const True) r2
                    , leftText r3
                    , leftText r4
                    , leftText r5
                    )
            chownR `shouldBe` True
            newOwnerChmodR `shouldBe` True
            oldOwnerChmodR `shouldBe` "not authorized: chmod rights belong to the row owner and the admins"
            unknownUser `shouldBe` "unknown user"
            ownerless `shouldBe` "the table has no owner column (ownerless)"

        it "chgrp sets, updates and removes the (row, group) mode entries" $ do
            (firstMode, updatedMode, removed, removedAgain) <- runSqlite ":memory:" $ do
                migrateDummyAll
                u1 <- plainUser "u1"
                g <- seedGroup "readers" []
                did <- seedDoc (Just u1) 0 0 "doc"
                groupPerm did u1 g 4
                m1 <- DbAuth.rowGroupPerms (Proxy :: Proxy DummyDoc) did
                groupPerm did u1 g 6
                m2 <- DbAuth.rowGroupPerms (Proxy :: Proxy DummyDoc) did
                _ <- Db.UnixPerm.removeRowGroupPerm (Db.Versioned.AuditCtx (Just u1) testTime Nothing) did g
                m3 <- DbAuth.rowGroupPerms (Proxy :: Proxy DummyDoc) did
                r <- Db.UnixPerm.removeRowGroupPerm (Db.Versioned.AuditCtx (Just u1) testTime Nothing) did g
                pure (M.lookup g m1, M.lookup g m2, M.lookup g m3, either (const False) (const True) r)
            firstMode `shouldBe` Just 4
            updatedMode `shouldBe` Just 6
            removed `shouldBe` Nothing
            removedAgain `shouldBe` True

        it "chgrp validates the group, the mode and the rights" $ do
            (unknownGroup, badMode, stranger) <- runSqlite ":memory:" $ do
                migrateDummyAll
                u1 <- plainUser "u1"
                u2 <- plainUser "u2"
                did <- seedDoc (Just u1) 0 0 "doc"
                r1 <- Db.UnixPerm.setRowGroupPerm (Db.Versioned.AuditCtx (Just u1) testTime Nothing) did (toSqlKey 999) 4
                r2 <- Db.UnixPerm.setRowGroupPerm (Db.Versioned.AuditCtx (Just u1) testTime Nothing) did (toSqlKey 1) 9
                g <- seedGroup "readers" []
                r3 <- Db.UnixPerm.setRowGroupPerm (Db.Versioned.AuditCtx (Just u2) testTime Nothing) did g 4
                pure (leftText r1, leftText r2, leftText r3)
            unknownGroup `shouldBe` "unknown group"
            badMode `shouldBe` "the mode byte's upper nibble is reserved"
            stranger `shouldBe` "not authorized: chmod rights belong to the row owner and the admins"

        it "every chmod / chown / chgrp write is audited" $ do
            n <- runSqlite ":memory:" $ do
                migrateDummyAll
                u1 <- plainUser "u1"
                u2 <- plainUser "u2"
                g <- seedGroup "readers" []
                did <- seedDoc (Just u1) 0 0 "doc"
                _ <- Db.UnixPerm.chmod (Db.Versioned.AuditCtx (Just u1) testTime Nothing) did 6 0
                _ <- Db.UnixPerm.chown (Db.Versioned.AuditCtx (Just u1) testTime Nothing) did u2
                _ <- Db.UnixPerm.setRowGroupPerm (Db.Versioned.AuditCtx (Just u2) testTime Nothing) did g 4
                _ <- Db.UnixPerm.removeRowGroupPerm (Db.Versioned.AuditCtx (Just u2) testTime Nothing) did g
                length <$> selectList [AuthModel.AuditEntryEntity ==. "DummyDoc"] []
            n `shouldBe` 4

-- | The read check of an ownerless participating row.
canReadOwnerless :: MonadIO m => DbAuth.Actor -> OwnerlessDocId -> SqlPersistT m Bool
canReadOwnerless actor oid = do
    m <- DbAuth.fetchByKey (Proxy :: Proxy OwnerlessDoc) actor oid
    pure (maybe False (const True) m)
