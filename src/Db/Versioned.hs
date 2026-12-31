{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeFamilies #-}
{-# LANGUAGE TypeFamilyDependencies #-}
{-# LANGUAGE TypeOperators #-}
{-# LANGUAGE UndecidableInstances #-}
-- | The \"current + revision + audit\" write machinery shared by every
-- versioned entity, plus the authorization chokepoints and the flat
-- audit-entry writer used by the non-versioned tables.
module Db.Versioned
    ( RevisionMeta (..)
    , AuditCtx (..)
    , noActorCtx
    , Versioned (..)
    , rowKey
    , authorizeTargets
    , assertWrite
    , insertVersioned
    , saveVersioned
    , saveVersionedAs
    , restoreVersioned
    , insertAudit
    , auditRow
    ) where

import Control.Monad (forM_)
import Control.Monad.IO.Class (MonadIO)
import Data.Int (Int64)
import Data.Maybe (catMaybes)
import Data.Proxy (Proxy (..))
import Data.Text (Text)
import Data.Time.Clock (UTCTime)
import Data.Aeson (ToJSON, toJSON)
import Database.Persist
    ( Key
    , PersistEntity
    , PersistEntityBackend
    , SafeToInsert
    , ToBackendKey
    , get
    , insert
    , insert_
    , replace
    )
import Database.Persist.Sql
    ( SqlBackend
    , SqlPersistT
    , fromSqlKey
    )
import qualified AuthModel
import qualified DbAuth
import qualified AuthError

-- | Who changed what and when: attached to every revision and audit row.
data RevisionMeta = RevisionMeta
    { rmActor :: Maybe AuthModel.UserId
    -- ^ NULL for batch imports until the authentication layer exists
    , rmAt :: UTCTime
    , rmNote :: Maybe Text
    -- ^ free-text reason of the change
    , rmIp :: Maybe Text
    -- ^ the client IP of the change when it originates from an HTTP
    -- request ('Foundation.requestIp'), NULL for CLI and import writes
    }

-- | The audited-write context: the acting user (NULL for the bootstrap
-- writes: CLI and imports), the time of the change and the client IP
-- it originated from. One record instead of the
-- @(Maybe UserId, UTCTime, Maybe Text)@ triple every audited write of
-- the Db layers takes; the versioned writes extend it with the
-- free-text note ('RevisionMeta').
data AuditCtx = AuditCtx
    { acActor :: Maybe AuthModel.UserId
    -- ^ the acting user; NULL for the bootstrap writes
    , acAt :: UTCTime
    -- ^ the time of the write
    , acIp :: Maybe Text
    -- ^ the client IP of the write when it originates from an HTTP
    -- request, NULL for CLI and import writes
    }
    deriving (Eq, Show)

-- | The context of a bootstrap write: no actor, no client IP (the CLI
-- utilities and the import paths).
noActorCtx :: UTCTime -> AuditCtx
noActorCtx at = AuditCtx Nothing at Nothing

-- | Entities following the current + revision pattern. The instances are
-- mechanical: 'toRevision' copies the snapshot columns, 'fromRevision'
-- fills a current row from a snapshot (keeping the caller-provided
-- bookkeeping columns that the revision does not store).
class
    ( DbAuth.Protected e
    , Eq e
    , PersistEntity e
    , PersistEntityBackend e ~ SqlBackend
    , PersistEntity (RevisionOf e)
    , PersistEntityBackend (RevisionOf e) ~ SqlBackend
    , SafeToInsert e
    , SafeToInsert (RevisionOf e)
    , ToBackendKey SqlBackend e
    , ToBackendKey SqlBackend (RevisionOf e)
    , ToJSON e
    ) => Versioned e where
    type RevisionOf e = r | r -> e
    -- | version + 1 (and refresh the updatedAt column, when present)
    bumpVersion :: e -> UTCTime -> e
    -- | current row -> full revision snapshot
    toRevision :: Key e -> e -> RevisionMeta -> RevisionOf e
    -- | revision snapshot -> current row; the first argument is the current
    -- row and provides the bookkeeping columns not stored in the snapshot
    -- (createdAt, version, updatedAt: 'bumpVersion' owns them)
    fromRevision :: e -> RevisionOf e -> e
    -- | the parent of a revision row
    revisionParent :: RevisionOf e -> Key e
    -- | audit domain key for display/filtering, e.g. \"ref:1234\"
    auditKeyOf :: Key e -> e -> Text

-- | The surrogate SQL row key of any persistent key: what
-- 'AuthModel.AuditEntry' points at.
rowKey :: ToBackendKey SqlBackend record => Key record -> Int64
rowKey = fromSqlKey

-- | The authorization gate of every versioned write: when the actor is
-- recorded, its effective permission set must cover the write on every
-- affected target (the old row and the new row, so a self-scope user can
-- neither modify somebody else's row nor re-parent a row into their scope).
-- A NULL actor is the pre-authentication legacy path (batch imports) and
-- passes; once authentication exists every write will carry an actor.
authorizeTargets :: MonadIO m => RevisionMeta -> [DbAuth.Target] -> SqlPersistT m ()
authorizeTargets meta targets =
    forM_ (rmActor meta) $ \uid -> do
        actor <- DbAuth.loadActor DbAuth.writePathRegistry uid
        mapM_ (DbAuth.assertActor actor DbAuth.ActWrite) targets

-- | Insert a new versioned row: current row (version 1) + revision
-- snapshot + audit entry, in one transaction.
insertVersioned
    :: forall e m
     . (Versioned e, MonadIO m)
    => e
    -> RevisionMeta
    -> SqlPersistT m (Key e)
insertVersioned new meta = do
    authorizeTargets meta [DbAuth.targetForNew (Proxy :: Proxy e) new]
    let new' = bumpVersion new (rmAt meta)
    k <- insert new'
    rk <- insert (toRevision k new' meta)
    insertAudit k Nothing new' rk "create" meta
    pure k

-- | Update an existing versioned row: current row bump + revision
-- snapshot + audit entry, in one transaction. When the new row carries
-- no data change (its data columns equal the current ones) nothing at
-- all is written: no bump, no revision, no audit entry. The version and
-- the other bookkeeping columns are always taken from the current row:
-- the version of the row the caller passes is ignored, so a fresh row
-- built from scratch (e.g. by the xlsx import) cannot rewind the version
-- counter and collide with an existing revision.
saveVersioned
    :: forall e m
     . (Versioned e, MonadIO m)
    => Key e
    -> e
    -> RevisionMeta
    -> SqlPersistT m ()
saveVersioned k new meta = do
    mold <- get k
    authorizeTargets meta $ catMaybes
        [ DbAuth.targetForSaved (Proxy :: Proxy e) k <$> mold
        , Just (DbAuth.targetForSaved (Proxy :: Proxy e) k new)
        ]
    saveVersionedAs "update" k new meta

-- | 'saveVersioned' without the grant-layer authorization gate, under
-- its own audit action name: for the writes whose authorization is the
-- caller's - the participating tables of the Unix model are gated by
-- their own libraries on the row's facts ('DbAuth.canUnix', the whole
-- ADR-0001 precedence) before they get here, which the grant-layer
-- gate of 'saveVersioned' cannot express. The row bump, the revision
-- snapshot and the audit entry are exactly 'saveVersioned''s; the
-- no-change rule applies the same way (nothing is written when the
-- caller's row changes no data column).
saveVersionedAs
    :: forall e m
     . (Versioned e, MonadIO m)
    => Text -- ^ the audit action name (e.g. \"deactivate\")
    -> Key e
    -> e
    -> RevisionMeta
    -> SqlPersistT m ()
saveVersionedAs action k new meta = do
    mold <- get k
    -- the comparison goes through the revision snapshot: it holds
    -- exactly the data columns, so this is \"the data does not change\"
    -- regardless of the bookkeeping columns the caller passed
    case mold of
        Nothing -> do
            let new' = bumpVersion new (rmAt meta)
            replace k new'
            rk <- insert (toRevision k new' meta)
            insertAudit k Nothing new' rk action meta
        Just old -> do
            -- the bookkeeping columns (version, createdAt, updatedAt) come
            -- from the current row, the data columns from the caller: a
            -- caller that builds a fresh row from scratch (an xlsx import
            -- re-creating an existing entity from the file, with version 0)
            -- must not rewind the version to 1, which would collide with
            -- the already existing revision of version 1
            let merged = fromRevision old (toRevision k new meta)
            if merged == old
                then pure ()
                else do
                    let new' = bumpVersion merged (rmAt meta)
                    replace k new'
                    rk <- insert (toRevision k new' meta)
                    insertAudit k (Just old) new' rk action meta

-- | Restore a current row from any of its revision snapshots. The old
-- snapshot is copied to a new version (history is never rewritten).
-- A missing revision or parent row (e.g. a stale restore click) is an
-- expected failure and comes back as 'Left'.
restoreVersioned
    :: forall e m
     . (Versioned e, MonadIO m)
    => Key (RevisionOf e)
    -> RevisionMeta
    -> SqlPersistT m (Either AuthError.AuthError (Key (RevisionOf e)))
restoreVersioned rk meta = do
    mrev <- get rk
    case mrev of
        Nothing -> pure (Left (AuthError.ErrRevisionNotFound (rowKey rk)))
        Just rev -> do
            let k = revisionParent rev
            mcur <- get k
            case mcur of
                Nothing -> pure (Left (AuthError.ErrCurrentRowMissing (rowKey rk)))
                Just cur -> do
                    let restored = bumpVersion (fromRevision cur rev) (rmAt meta)
                    -- the write is authorized even when it turns out to
                    -- change nothing (the permission covers the attempt)
                    authorizeTargets meta [DbAuth.targetForSaved (Proxy :: Proxy e) k restored]
                    -- the snapshot equals the current data: restoring it
                    -- changes nothing, so nothing is written and the
                    -- requested revision is reported as the current one
                    if fromRevision cur rev == cur
                        then pure (Right rk)
                        else do
                            replace k restored
                            rk' <- insert (toRevision k restored meta)
                            insertAudit k (Just cur) restored rk' "restore" meta
                            pure (Right rk')

-- | The audit entry of a versioned write: the full before/after row
-- snapshots (the revision rows hold the same data, this is the flat
-- display copy; e.g. a host app's own parameter update is visible
-- right in the audit feed).
insertAudit
    :: forall e m
     . (Versioned e, MonadIO m)
    => Key e
    -> Maybe e
    -> e
    -> Key (RevisionOf e)
    -> Text
    -> RevisionMeta
    -> SqlPersistT m ()
insertAudit k mold row revKey action meta =
    insert_ AuthModel.AuditEntry
        { AuthModel.auditEntryEntity = DbAuth.permEntity (Proxy :: Proxy e)
        , AuthModel.auditEntryRefRowId = rowKey revKey
        , AuthModel.auditEntryRefKey = auditKeyOf k row
        , AuthModel.auditEntryAction = action
        , AuthModel.auditEntryActorId = rmActor meta
        , AuthModel.auditEntryAt = rmAt meta
        , AuthModel.auditEntryNote = rmNote meta
        , AuthModel.auditEntryBefore = toJSON <$> mold
        , AuthModel.auditEntryAfter = Just (toJSON row)
        , AuthModel.auditEntryIp = rmIp meta
        }

-- | Audit a write on a table that has no revision table: single rows are
-- audited directly, with before/after JSON snapshots. The Int64 row key is
-- stored in the audit entry.
auditRow
    :: (MonadIO m, ToJSON a, ToJSON b)
    => Text
    -> Int64
    -> Text
    -> Text
    -> Maybe AuthModel.UserId
    -> UTCTime
    -> Maybe Text
    -> Maybe Text
    -> Maybe a
    -> Maybe b
    -> SqlPersistT m ()
auditRow entity refRowId refKey action actor at note mip before after =
    insert_ AuthModel.AuditEntry
        { AuthModel.auditEntryEntity = entity
        , AuthModel.auditEntryRefRowId = refRowId
        , AuthModel.auditEntryRefKey = refKey
        , AuthModel.auditEntryAction = action
        , AuthModel.auditEntryActorId = actor
        , AuthModel.auditEntryAt = at
        , AuthModel.auditEntryNote = note
        , AuthModel.auditEntryBefore = toJSON <$> before
        , AuthModel.auditEntryAfter = toJSON <$> after
        , AuthModel.auditEntryIp = mip
        }

-- | The actor must be able to write this target (defense in depth on top
-- of the route-level check): the write functions of this module are the
-- chokepoint of the admin edits. Nothing (the CLI bootstrap path)
-- bypasses the assertion.
assertWrite :: MonadIO m => Maybe AuthModel.UserId -> DbAuth.Target -> SqlPersistT m ()
assertWrite muid target =
    forM_ muid $ \uid -> do
        actor <- DbAuth.loadActor DbAuth.writePathRegistry uid
        DbAuth.assertActor actor DbAuth.ActWrite target
