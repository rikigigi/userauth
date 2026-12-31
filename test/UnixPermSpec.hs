{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RankNTypes #-}
-- | The Unix-permission attachment mechanism (ADR-0002):
-- 'ModelGen.withUnixPermTables' derives the @<Entity>GroupPerm@ side table
-- of a participating entity at TH time, and the 'UnixPerm.UnixPermRow'
-- class exposes owner\/modes so the entity plugs into the access
-- decision. Tested here with the dummy entities of \"UnixPermDocs\"
-- against a temp sqlite database: what is asserted is the migration
-- contract (side table exists, typed FK, unique (refRowId, groupId)) and
-- the class contract (owner skipped for ownerless tables). The access
-- decision itself is tested by \"UnixDecisionSpec\" (pure) and
-- \"UnixAccessSpec\" (against the database).
module UnixPermSpec (spec) where

import Control.Exception (SomeException, try)
import Control.Monad.IO.Class (MonadIO)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Time.Calendar (fromGregorian)
import Data.Time.Clock (UTCTime (..))
import Data.Word (Word8)
import Database.Persist
import Database.Persist.Sql (Single (Single), SqlPersistT, rawSql)
import Database.Persist.Sqlite (runSqlite, toSqlKey)
import Test.Hspec

import AuthModel
import UnixPerm (UnixPermRow (..))
import UnixPermDocs
    ( DummyDoc (..)
    , DummyDocGroupPerm (..)
    , DummyDocId
    , OwnerlessDoc (..)
    , migrateDummyAll
    )

testTime :: UTCTime
testTime = UTCTime (fromGregorian 2026 10 20) 0

-- | A participating dummy doc plus one group: the seed of a
-- (refRowId, groupId) pair.
seedDocGroup :: MonadIO m => SqlPersistT m (DummyDocId, GroupId)
seedDocGroup = do
    did <- insert DummyDoc
        { dummyDocOwnerUserId = Nothing
        , dummyDocOwnerMode = 6
        , dummyDocOthersMode = 0
        , dummyDocName = "doc"
        }
    gid <- insert Group{groupName = "refs", groupCreatedAt = testTime}
    pure (did, gid)

-- | Run one action in a fresh migrated database and expect it to die with
-- the given sqlite constraint message.
shouldFailWith :: Text -> (forall m. MonadIO m => SqlPersistT m ()) -> Expectation
shouldFailWith needle action = do
    r <- try (runSqlite ":memory:" (migrateDummyAll >> action))
        :: IO (Either SomeException ())
    case r of
        Left e -> show e `shouldContain` T.unpack needle
        Right () ->
            expectationFailure ("expected a constraint failure, got success: " ++ T.unpack needle)

-- | The CREATE TABLE statement of one table of the migrated temp database.
tableSql :: MonadIO m => Text -> SqlPersistT m Text
tableSql name = do
    rows <- rawSql
        "SELECT sql FROM sqlite_master WHERE type='table' AND name=?"
        [toPersistValue name]
    case rows of
        [Single sql] -> pure sql
        _ -> error ("tableSql: no such table " ++ T.unpack name)

-- | Infix substring assertion with a readable failure message (the sqlite
-- master schema is a big single line, hspec's default diff is unreadable).
shouldHave :: Text -> Text -> Expectation
actual `shouldHave` needle
    | needle `T.isInfixOf` actual = pure ()
    | otherwise =
        expectationFailure
            ("expected to find " ++ show needle ++ " in: " ++ T.unpack actual)

shouldNotHave :: Text -> Text -> Expectation
actual `shouldNotHave` needle
    | needle `T.isInfixOf` actual =
        expectationFailure ("expected NOT to find " ++ show needle ++ " in: " ++ T.unpack actual)
    | otherwise = pure ()

spec :: Spec
spec = describe "withUnixPermTables / UnixPermRow" $ do
    it "generates the side table of a participating entity and migrates it" $ do
        (ownedSql, ownerlessSql, ownerlessPermSql) <- runSqlite ":memory:" $ do
            migrateDummyAll
            (,,)
                <$> tableSql "dummy_doc_group_perm"
                <*> tableSql "ownerless_doc"
                <*> tableSql "ownerless_doc_group_perm"
        ownedSql `shouldHave` "\"ref_row_id\""
        ownedSql `shouldHave` "\"group_id\""
        ownedSql `shouldHave` "\"mode\""
        ownedSql `shouldHave` "REFERENCES \"dummy_doc\""
        ownedSql `shouldHave` "UNIQUE (\"ref_row_id\",\"group_id\")"
        -- the ownerless entity keeps its own owner-less columns
        ownerlessSql `shouldNotHave` "owner_user_id"
        -- and still gets its side table
        ownerlessPermSql `shouldHave` "\"ref_row_id\""

    it "rejects a duplicate (refRowId, groupId) pair" $
        shouldFailWith "UNIQUE constraint failed" $ do
            (did, gid) <- seedDocGroup
            let perm = DummyDocGroupPerm
                    { dummyDocGroupPermRefRowId = did
                    , dummyDocGroupPermGroupId = gid
                    , dummyDocGroupPermMode = 4
                    }
            insert_ perm
            insert_ perm

    it "enforces the typed foreign key on refRowId" $
        shouldFailWith "FOREIGN KEY constraint failed" $ do
            (_, gid) <- seedDocGroup
            insert_ DummyDocGroupPerm
                { dummyDocGroupPermRefRowId = toSqlKey 999
                , dummyDocGroupPermGroupId = gid
                , dummyDocGroupPermMode = 4
                }

    it "the mode columns are Word8 and survive a round trip" $ do
        mode <- runSqlite ":memory:" $ do
            migrateDummyAll
            (did, gid) <- seedDocGroup
            pk <- insert DummyDocGroupPerm
                { dummyDocGroupPermRefRowId = did
                , dummyDocGroupPermGroupId = gid
                , dummyDocGroupPermMode = 4
                }
            Just perm <- get pk
            pure (dummyDocGroupPermMode perm)
        mode `shouldBe` (4 :: Word8)

    it "a participating row exposes owner and modes through UnixPermRow" $ do
        let row = DummyDoc
                { dummyDocOwnerUserId = Just (toSqlKey 42)
                , dummyDocOwnerMode = 6
                , dummyDocOthersMode = 4
                , dummyDocName = "doc"
                }
        permOwner row `shouldBe` Just (toSqlKey 42)
        permOwnerMode row `shouldBe` 6
        permOthersMode row `shouldBe` 4

    it "an ownerless row exposes no owner: the owner access step is skipped" $ do
        let row = OwnerlessDoc
                { ownerlessDocOwnerMode = 6
                , ownerlessDocOthersMode = 0
                , ownerlessDocName = "doc"
                }
        permOwner row `shouldBe` Nothing
        permOwnerMode row `shouldBe` 6
        permOthersMode row `shouldBe` 0
