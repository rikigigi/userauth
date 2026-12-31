{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE FlexibleInstances #-}
{-# LANGUAGE GADTs #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE MultiParamTypeClasses #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE StandaloneDeriving #-}
{-# LANGUAGE TemplateHaskell #-}
{-# LANGUAGE TypeFamilies #-}
{-# LANGUAGE TypeOperators #-}
{-# LANGUAGE UndecidableInstances #-}
-- | The shared dummy participating entities of the userauth test suite:
-- the 'ModelGen.withUnixPermTables' splice of the definitions of
-- \"UnixPermModels\", their 'UnixPerm.UnixPermRow' and 'DbAuth.Protected'
-- instances (the way an application plugs a participating entity into the
-- library) and the migration. Both the attachment-mechanism spec
-- (\"UnixPermSpec\") and the access-decision spec (\"UnixAccessSpec\")
-- exercise these entities.
module UnixPermDocs
    ( DummyDoc (..)
    , DummyDocId
    , DummyDocGroupPerm (..)
    , DummyDocGroupPermId
    , OwnerlessDoc (..)
    , OwnerlessDocId
    , OwnerlessDocGroupPerm (..)
    , OwnerlessDocGroupPermId
    , migrateDummyAll
    ) where

import Control.Monad.IO.Class (MonadIO)
import Data.Text (Text)
import Data.Word (Word8)
import Database.Persist.Sql (SqlPersistT, runMigration)
import Database.Persist.TH (mkMigrate, mkPersist, share, sqlSettings)
import AuthModel (GroupId, UserId)
import qualified AuthModel
import qualified DbAuth
import ModelGen (withUnixPermTables)
import UnixPerm (UnixPermRow (..))
import UnixPermModels (dummyDefs)

$(share
    [ mkPersist sqlSettings
    , mkMigrate "migrateUnixPermAll"
    ]
    (withUnixPermTables ["DummyDoc", "OwnerlessDoc"] dummyDefs))

-- one 'UnixPermRow' instance per participating entity: the ownerless one
-- has no owner column, so its owner is always Nothing (the owner access
-- step is skipped)
instance UnixPermRow DummyDoc where
    permOwner = dummyDocOwnerUserId
    permOwnerMode = dummyDocOwnerMode
    permOthersMode = dummyDocOthersMode

instance UnixPermRow OwnerlessDoc where
    permOwner _ = Nothing
    permOwnerMode = ownerlessDocOwnerMode
    permOthersMode = ownerlessDocOthersMode

-- participating tables plug into the precedence through
-- 'DbAuth.unixFactsOfRow'; every other entity of an application keeps the
-- default (no Unix facts, grant layer only)
instance DbAuth.Protected DummyDoc where
    permEntity _ = "DummyDoc"
    unixFactsOf _ = DbAuth.unixFactsOfRow

instance DbAuth.Protected OwnerlessDoc where
    permEntity _ = "OwnerlessDoc"
    unixFactsOf _ = DbAuth.unixFactsOfRow

-- | The library's tables plus the dummy ones: the migration every spec of
-- this model runs.
migrateDummyAll :: MonadIO m => SqlPersistT m ()
migrateDummyAll = do
    _ <- runMigration AuthModel.migrateAll
    _ <- runMigration migrateUnixPermAll
    pure ()
