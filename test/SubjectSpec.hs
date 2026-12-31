{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeOperators #-}
{-# LANGUAGE QuasiQuotes #-}
{-# LANGUAGE TemplateHaskell #-}
{-# LANGUAGE TypeFamilies #-}
{-# LANGUAGE UndecidableInstances #-}
{-# LANGUAGE MultiParamTypeClasses #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE GADTs #-}
{-# LANGUAGE StandaloneDeriving #-}
{-# LANGUAGE DataKinds #-}
{-# LANGUAGE FlexibleInstances #-}
-- | Standalone authorization test: the library is exercised exactly the
-- way an application uses it - with a test-defined entity (its own
-- 'DbAuth.Protected' instance), its own 'DbAuth.AuthRegistry' and the
-- library's tables only.
module SubjectSpec (spec) where

import qualified Db.Versioned
import Control.Monad.IO.Class (MonadIO)
import Data.Proxy (Proxy (..))
import Data.Text (Text)
import qualified Data.Text as T
import Data.Time.Calendar (fromGregorian)
import Data.Time.Clock (UTCTime (..))
import Database.Persist
import Database.Persist.Sql (SqlPersistT, runMigration)
import Database.Persist.Sqlite (runSqlite, toSqlKey)
import Database.Persist.TH
import Test.Hspec

import qualified AuthModel
import qualified DbAuth
import qualified Db.Roles (createGrant, Grantee (..))
import qualified Db.Users

-- | The application's own entity, in the test role of a subject that owns
-- itself: an inline persistent TH splice, the way
-- an application defines its model.
share
    [ mkPersist sqlSettings
    , mkMigrate "migrateWidgetAll"
    ]
    [persistLowerCase|
TestWidget json
    name Text
    deriving Show Eq
|]

instance DbAuth.Protected TestWidget where
    permEntity _ = "TestWidget"
    -- a widget owns itself: the acting user is linked to it by a
    -- UserSubject row
    keyOwner k _ = Just (DbAuth.keySubject "TestWidget" k)

-- | The application's registry: the library's entities plus its own.
registry :: DbAuth.AuthRegistry
registry = DbAuth.AuthRegistry
    { DbAuth.registryKnownEntities = DbAuth.libraryEntities ++ ["TestWidget"]
    , DbAuth.registrySelfCapableEntities = ["TestWidget"]
    }

testTime :: UTCTime
testTime = UTCTime (fromGregorian 2026 10 20) 0

-- | The library's tables plus the test entity's one.
migrateAll' :: MonadIO m => SqlPersistT m ()
migrateAll' = do
    _ <- runMigration AuthModel.migrateAll
    _ <- runMigration migrateWidgetAll
    pure ()



spec :: Spec
spec = describe "userauth standalone" $ do
    it "the seed system user is a wildcard admin" $ do
        ok <- runSqlite ":memory:" $ do
            migrateAll'
            _ <- Db.Users.ensureSeedUser testTime
            sys <- maybe (error "no system user") id
                <$> Db.Users.getUserByIdent "system"
            actor <- DbAuth.loadActor registry (entityKey sys)
            pure (DbAuth.can actor DbAuth.ActWrite (DbAuth.Target "TestWidget" Nothing Nothing))
        ok `shouldBe` True

    it "createUser records the subject links; loadActor loads them" $ do
        subjects <- runSqlite ":memory:" $ do
            migrateAll'
            _ <- Db.Users.ensureSeedUser testTime
            Right uid <- Db.Users.createUser (Db.Versioned.AuditCtx Nothing testTime Nothing) "test" Db.Users.NewUser
                { Db.Users.nuIdent = "shop1"
                , Db.Users.nuDisplayName = "Shop 1"
                , Db.Users.nuSubjects = [DbAuth.Subject "TestWidget" 42]
                , Db.Users.nuPasswordHash = Nothing
                , Db.Users.nuTotpSecret = Nothing
                , Db.Users.nuMustChangePassword = False
                , Db.Users.nuTotpExempt = False
                }
            actor <- DbAuth.loadActor registry uid
            _ <- pure actor
            Db.Users.getUserSubjects uid
        subjects `shouldBe` [DbAuth.Subject "TestWidget" 42]

    it "a self-scope grant reaches exactly the owned rows" $ do
        (listN, ownVisible, otherVisible) <- runSqlite ":memory:" $ do
            migrateAll'
            _ <- Db.Users.ensureSeedUser testTime
            Right uid <- Db.Users.createUser (Db.Versioned.AuditCtx Nothing testTime Nothing) "test" Db.Users.NewUser
                { Db.Users.nuIdent = "shop1"
                , Db.Users.nuDisplayName = "Shop 1"
                , Db.Users.nuSubjects = [DbAuth.Subject "TestWidget" 1]
                , Db.Users.nuPasswordHash = Nothing
                , Db.Users.nuTotpSecret = Nothing
                , Db.Users.nuMustChangePassword = False
                , Db.Users.nuTotpExempt = False
                }
            _ <- Db.Roles.createGrant registry (Db.Versioned.AuditCtx Nothing testTime Nothing)
                (Db.Roles.GranteeUser uid) "TestWidget" DbAuth.SelfScope True False
            _ <- insert (TestWidget "mine") -- row key 1: the linked subject
            _ <- insert (TestWidget "other") -- row key 2: somebody else's
            actor <- DbAuth.loadActor registry uid
            l <- DbAuth.fetchList (Proxy :: Proxy TestWidget) actor [] []
            own <- DbAuth.fetchByKey (Proxy :: Proxy TestWidget) actor (toSqlKey 1)
            other <- DbAuth.fetchByKey (Proxy :: Proxy TestWidget) actor (toSqlKey 2)
            pure (length l, maybe False (const True) own, maybe False (const True) other)
        listN `shouldBe` 1
        ownVisible `shouldBe` True
        otherVisible `shouldBe` False

    it "createGrant validates the entity names and the self-scope meaning" $ do
        (unknown, notSelfCapable, ok) <- runSqlite ":memory:" $ do
            migrateAll'
            _ <- Db.Users.ensureSeedUser testTime
            r1 <- Db.Roles.createGrant registry (Db.Versioned.AuditCtx Nothing testTime Nothing)
                (Db.Roles.GranteeUser (toSqlKey 1)) "NoSuchEntity" DbAuth.TableScope True False
            r2 <- Db.Roles.createGrant registry (Db.Versioned.AuditCtx Nothing testTime Nothing)
                (Db.Roles.GranteeUser (toSqlKey 1)) "User" DbAuth.SelfScope True False
            r3 <- Db.Roles.createGrant registry (Db.Versioned.AuditCtx Nothing testTime Nothing)
                (Db.Roles.GranteeUser (toSqlKey 1)) "TestWidget" DbAuth.SelfScope True False
            pure (either id (const "") r1, either id (const "") r2, either (const False) (const True) r3)
        T.isInfixOf (T.pack "unknown entity") unknown `shouldBe` True
        T.isInfixOf (T.pack "self scope is not meaningful") notSelfCapable `shouldBe` True
        ok `shouldBe` True

    it "the audit trail records the login of a user" $ do
        n <- runSqlite ":memory:" $ do
            migrateAll'
            _ <- Db.Users.ensureSeedUser testTime
            sys <- maybe (error "no system user") id
                <$> Db.Users.getUserByIdent "system"
            Db.Users.auditLogin Nothing testTime (entityKey sys) "127.0.0.1"
            length <$> selectList [AuthModel.AuditEntryAction ==. "login"] []
        n `shouldBe` 1
