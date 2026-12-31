{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
-- | The admin side of the Unix permission model (ADR-0001):
-- the chmod\/chown\/chgrp writes on a row of a participating table and
-- the rights predicate they enforce - the owner always (no mode bit
-- needed, like real chmod), plus the writeAll admins. These rights are
-- Unix-native: they do not go through the role\/Grant layer (an owner
-- may hold no Grant at all).
--
-- One generic implementation serves every participating entity: the
-- schema of 'ModelGen.withUnixPermTables' is uniform and validated at
-- splice time (@owner_mode@, @others_mode@, @owner_user_id@ on the entity
-- table, @ref_row_id@ \/ @group_id@ \/ @mode@ on the generated side
-- table). The side-table statements are the generic SQL of that schema;
-- every write is audited like the other library writes.
module Db.UnixPerm
    ( canChmodRow
    , chmod
    , chown
    , setRowGroupPerm
    , removeRowGroupPerm
    ) where

import Control.Monad (unless)
import Control.Monad.IO.Class (MonadIO)
import Data.Int (Int64)
import Data.Proxy (Proxy (..))
import Data.Text (Text)
import qualified Data.Text as T
import Data.Word (Word8)
import Database.Persist
    ( Key
    , PersistEntity
    , ToBackendKey
    , entityDef
    , get
    , toPersistValue
    )
import Database.Persist.EntityDef.Internal (EntityDef (..))
import Database.Persist.Names (unEntityNameDB)
import Database.Persist.Sql
    ( Single (Single)
    , SqlBackend
    , SqlPersistT
    , fromSqlKey
    , rawExecute
    , rawExecuteCount
    , rawSql
    )
import qualified AuthModel
import qualified DbAuth
import qualified UnixPerm
import Db.Versioned (AuditCtx (..), auditRow)

-- | Whether the actor holds the chmod\/chown\/chgrp rights on a row with
-- this Unix owner: the owner itself, or a writeAll admin. Pure, for the
-- route gates of the application; the write functions below enforce the
-- same rule again (defense in depth).
canChmodRow :: DbAuth.Actor -> Maybe AuthModel.UserId -> Bool
canChmodRow actor mowner =
    mowner == Just (DbAuth.actorUserId actor)
        || any AuthModel.roleWriteAll (DbAuth.actorRoles actor)

-- | The authorization of every write of this module: 'Nothing' is the CLI
-- bootstrap path and passes (like every write chokepoint of the library);
-- a user must be the owner of the row or hold the writeAll admin flag.
authorizeChmod
    :: (UnixPerm.UnixPermRow e, MonadIO m)
    => Maybe AuthModel.UserId
    -> e
    -> SqlPersistT m Bool
authorizeChmod Nothing _ = pure True
authorizeChmod (Just uid) row
    | UnixPerm.permOwner row == Just uid = pure True
    | otherwise = DbAuth.isAdminWriteAll (Just uid)

-- | The shared prologue of every write of this module: the row must exist
-- and the actor must hold the chmod rights on it; the action runs only
-- then, with the loaded row.
withChmodRights
    :: (UnixPerm.UnixPermRow e, ToBackendKey SqlBackend e, MonadIO m)
    => Maybe AuthModel.UserId
    -> Key e
    -> (e -> SqlPersistT m (Either Text ()))
    -> SqlPersistT m (Either Text ())
withChmodRights actor k action = do
    mrow <- get k
    case mrow of
        Nothing -> pure (Left "unknown row")
        Just row -> do
            ok <- authorizeChmod actor row
            if not ok then pure notAuthorized else action row

notAuthorized :: Either Text ()
notAuthorized =
    Left "not authorized: chmod rights belong to the row owner and the admins"

-- | The SQL table name of the entity itself (the side table's name comes
-- from 'DbAuth.unixPermSideTable').
tableOf :: PersistEntity e => Proxy e -> Text
tableOf p = unEntityNameDB (entityDB (entityDef p))

-- | The audit entry of one of these writes: entity name + @#@ + SQL row
-- key, the generic display key of a row the library knows nothing else
-- about. The note carries the change.
auditUnixPerm
    :: forall e m
     . (DbAuth.Protected e, ToBackendKey SqlBackend e, MonadIO m)
    => Key e
    -> AuditCtx
    -> Text -- ^ action
    -> Text -- ^ note
    -> SqlPersistT m ()
auditUnixPerm k (AuditCtx actor now mip) action note =
    auditRow
        (DbAuth.permEntity (Proxy :: Proxy e))
        (fromSqlKey k)
        (DbAuth.permEntity (Proxy :: Proxy e) <> "#" <> T.pack (show (fromSqlKey k)))
        action
        actor
        now
        (Just note)
        mip
        (Nothing :: Maybe Int64)
        (Nothing :: Maybe Int64)

-- | Set the owner and others mode bytes of a row. Fails with 'Left' on an
-- unknown row, a mode byte using the reserved upper nibble, or an actor
-- that is neither the owner nor a writeAll admin. Audited.
chmod
    :: forall e m
     . ( UnixPerm.UnixPermRow e
       , DbAuth.Protected e
       , ToBackendKey SqlBackend e
       , MonadIO m
       )
    => AuditCtx
    -> Key e
    -> Word8 -- ^ the new owner mode
    -> Word8 -- ^ the new others mode
    -> SqlPersistT m (Either Text ())
chmod (AuditCtx actor now mip) k ownerMode othersMode
    | ownerMode > UnixPerm.maxMode || othersMode > UnixPerm.maxMode =
        pure (Left "the mode byte's upper nibble is reserved")
    | otherwise = withChmodRights actor k $ \row -> do
        let p = Proxy :: Proxy e
            oldOwner = UnixPerm.permOwnerMode row
            oldOthers = UnixPerm.permOthersMode row
        rawExecute
            ( "UPDATE \"" <> tableOf p <> "\""
                <> " SET \"owner_mode\" = ?, \"others_mode\" = ? WHERE \"id\" = ?"
            )
            [ toPersistValue ownerMode
            , toPersistValue othersMode
            , toPersistValue (fromSqlKey k)
            ]
        auditUnixPerm
            k
            (AuditCtx actor now mip)
            "chmod"
            ( "owner mode "
                <> T.pack (show oldOwner)
                <> " -> "
                <> T.pack (show ownerMode)
                <> ", others mode "
                <> T.pack (show oldOthers)
                <> " -> "
                <> T.pack (show othersMode)
            )
        pure (Right ())

-- | Set the owner of a row (chown). Like the real chown, the new owner
-- is a user, never \"nobody\": a row cannot be disowned (an ownerless row
-- comes only from an ownerless table). Fails with 'Left' on an unknown
-- row, an unknown target user, an ownerless table (no @owner_user_id@
-- column to set) or an actor that is neither the owner nor a writeAll
-- admin. Audited.
chown
    :: forall e m
     . ( UnixPerm.UnixPermRow e
       , DbAuth.Protected e
       , ToBackendKey SqlBackend e
       , MonadIO m
       )
    => AuditCtx
    -> Key e
    -> AuthModel.UserId -- ^ the new owner
    -> SqlPersistT m (Either Text ())
chown (AuditCtx actor now mip) k newOwner = do
    mu <- get newOwner
    case mu of
        Nothing -> pure (Left "unknown user")
        Just _ -> withChmodRights actor k $ \row -> do
            hasOwner <- hasOwnerColumn (Proxy :: Proxy e)
            if not hasOwner
                then pure (Left "the table has no owner column (ownerless)")
                else do
                    rawExecute
                        ( "UPDATE \"" <> tableOf (Proxy :: Proxy e) <> "\""
                            <> " SET \"owner_user_id\" = ? WHERE \"id\" = ?"
                        )
                        [toPersistValue (Just newOwner), toPersistValue (fromSqlKey k)]
                    auditUnixPerm
                        k
                        (AuditCtx actor now mip)
                        "chown"
                        ( "owner "
                            <> maybe "none" (T.pack . show . fromSqlKey) (UnixPerm.permOwner row)
                            <> " -> "
                            <> T.pack (show (fromSqlKey newOwner))
                        )
                    pure (Right ())

-- | Does the entity table carry the optional @owner_user_id@ column?
-- Ownerless tables opt out of it (ADR-0002), so chown is meaningless on
-- them; the check reads the schema, not the row.
hasOwnerColumn :: (PersistEntity e, MonadIO m) => Proxy e -> SqlPersistT m Bool
hasOwnerColumn p = do
    rows <-
        rawSql
            ( "SELECT COUNT(*) FROM pragma_table_info('"
                <> tableOf p
                <> "') WHERE name = 'owner_user_id'"
            )
            []
    case rows of
        [Single n] -> pure (n > (0 :: Int64))
        _ -> pure False

-- | Give a group a mode on a row (the chgrp write): the (row, group)
-- entry of the generated side table is created, or updated when it
-- already exists. Fails with 'Left' on an unknown row, an unknown group,
-- a mode byte using the reserved upper nibble or an unauthorized actor.
-- Audited.
setRowGroupPerm
    :: forall e m
     . ( UnixPerm.UnixPermRow e
       , DbAuth.Protected e
       , ToBackendKey SqlBackend e
       , MonadIO m
       )
    => AuditCtx
    -> Key e
    -> Key AuthModel.Group
    -> Word8
    -> SqlPersistT m (Either Text ())
setRowGroupPerm (AuditCtx actor now mip) k gid mode
    | mode > UnixPerm.maxMode = pure (Left "the mode byte's upper nibble is reserved")
    | otherwise = do
        mg <- get gid
        case mg of
            Nothing -> pure (Left "unknown group")
            Just g -> withChmodRights actor k $ \_ -> do
                let p = Proxy :: Proxy e
                rawExecute
                    ( "INSERT INTO \"" <> DbAuth.unixPermSideTable p <> "\""
                        <> " (\"ref_row_id\", \"group_id\", \"mode\") VALUES (?, ?, ?)"
                        <> " ON CONFLICT (\"ref_row_id\", \"group_id\")"
                        <> " DO UPDATE SET \"mode\" = \"excluded\".\"mode\""
                    )
                    [ toPersistValue (fromSqlKey k)
                    , toPersistValue (fromSqlKey gid)
                    , toPersistValue mode
                    ]
                auditUnixPerm
                    k
                    (AuditCtx actor now mip)
                    "chgrp"
                    ( "group "
                        <> AuthModel.groupName g
                        <> " ("
                        <> T.pack (show (fromSqlKey gid))
                        <> ") mode "
                        <> T.pack (show mode)
                    )
                pure (Right ())

-- | Remove the (row, group) entry of the generated side table.
-- Idempotent: removing an absent entry is not an error (mirroring
-- 'Db.Groups.removeGroupMember'). Fails with 'Left' on an unknown row, an
-- unknown group or an unauthorized actor. Audited when a row is actually
-- removed.
removeRowGroupPerm
    :: forall e m
     . ( UnixPerm.UnixPermRow e
       , DbAuth.Protected e
       , ToBackendKey SqlBackend e
       , MonadIO m
       )
    => AuditCtx
    -> Key e
    -> Key AuthModel.Group
    -> SqlPersistT m (Either Text ())
removeRowGroupPerm (AuditCtx actor now mip) k gid = do
    mg <- get gid
    case mg of
        Nothing -> pure (Left "unknown group")
        Just _ -> withChmodRights actor k $ \_ -> do
            let p = Proxy :: Proxy e
            n <- rawExecuteCount
                ( "DELETE FROM \"" <> DbAuth.unixPermSideTable p <> "\""
                    <> " WHERE \"ref_row_id\" = ? AND \"group_id\" = ?"
                )
                [toPersistValue (fromSqlKey k), toPersistValue (fromSqlKey gid)]
            unless (n == (0 :: Int64)) $
                auditUnixPerm
                    k
                    (AuditCtx actor now mip)
                    "chgrp"
                    ( "group " <> T.pack (show (fromSqlKey gid)) <> " removed" )
            pure (Right ())
