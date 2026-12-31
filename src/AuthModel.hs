{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DerivingStrategies #-}
{-# LANGUAGE FlexibleInstances #-}
{-# LANGUAGE GADTs #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE MultiParamTypeClasses #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE StandaloneDeriving #-}
{-# LANGUAGE TemplateHaskell #-}
{-# LANGUAGE TypeOperators #-}
{-# LANGUAGE TypeFamilies #-}
{-# LANGUAGE UndecidableInstances #-}
-- The 'PersistField' \/ 'PersistFieldSql' Value instances below are deliberate
-- orphans: by convention they live in this model module (the apps import them
-- through it and must not define their own), so -Worphans is silenced here.
{-# OPTIONS_GHC -Wno-orphans #-}
-- | The database model of the userauth library: the tables it owns and
-- migrates (users, subjects, roles, grants, audit entries).
--
-- The entities are defined in @config/models@ (persistent syntax). An
-- application using this library keeps its own domain model and its own
-- migration; domain tables reference @AuthModel.UserId@ where they need
-- an acting-user foreign key. The entities named in the application's
-- 'ModelGen.withRevisionTables' call follow the \"current + revision\"
-- pattern (see the ModelGen module of this library).
module AuthModel
    ( module AuthModel
    ) where

import qualified Data.Aeson
import qualified Data.ByteString
import qualified Data.ByteString.Lazy
import qualified Data.Text.Encoding
import Data.Aeson (Value)
import Data.Int (Int64)
import Data.Text (Text)
import Data.Time.Clock (UTCTime)
import Database.Persist
    ( PersistField (fromPersistValue, toPersistValue)
    , PersistValue (PersistByteString, PersistText)
    )
import Database.Persist.Quasi (lowerCaseSettings)
import Database.Persist.Sql (PersistFieldSql (sqlType))
import Database.Persist.Types (SqlType (SqlString))
import Database.Persist.TH
    ( mkMigrate
    , mkPersist
    , persistFileWith
    , share
    , sqlSettings
    )

-- JSON columns. persistent 2.18 no longer provides PersistField instances
-- for Data.Aeson.Value; store as JSON text. Applications import this
-- instance through this module and must not define their own.
instance PersistField Value where
    toPersistValue = PersistText . Data.Text.Encoding.decodeUtf8 . toStrictBytes . Data.Aeson.encode
    fromPersistValue (PersistText t) =
        maybe (Left "AuthModel: invalid JSON value") Right
            $ Data.Aeson.decode
            $ fromStrictBytes $ Data.Text.Encoding.encodeUtf8 t
    fromPersistValue (PersistByteString bs) =
        maybe (Left "AuthModel: invalid JSON value") Right
            $ Data.Aeson.decode (fromStrictBytes bs)
    fromPersistValue _ = Left "AuthModel: JSON value stored in an unexpected format"

instance PersistFieldSql Value where
    sqlType _ = SqlString

toStrictBytes :: Data.ByteString.Lazy.ByteString -> Data.ByteString.ByteString
toStrictBytes = Data.ByteString.Lazy.toStrict

fromStrictBytes :: Data.ByteString.ByteString -> Data.ByteString.Lazy.ByteString
fromStrictBytes = Data.ByteString.Lazy.fromStrict

$(share
    [ mkPersist sqlSettings
    , mkMigrate "migrateAll"
    ]
    $(persistFileWith lowerCaseSettings "config/models"))
