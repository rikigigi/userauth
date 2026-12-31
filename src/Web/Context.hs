{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE FlexibleContexts #-}
-- | The authenticated request context: the actor with its effective
-- permission set, the client IP (for audit), and the request time.
--
-- SECURITY: This is created once per request and is immutable. Handlers
-- receive it as a parameter, so they cannot accidentally use a stale
-- or forged actor. The permissions inside are the ones loaded by
-- 'DbAuth.loadActor' - the single source of truth for authorization
-- decisions.
--
-- The pure permission-checking functions ('ctxCanRead', 'ctxCanWrite',
-- etc.) are separated from the Yesod-specific 'withContext' so they
-- can be unit-tested without a web server.
module Web.Context
    ( -- * The context type
      RequestContext (..)
    , mkContext

      -- * Permission checks (pure, testable without Yesod)
    , ctxCanRead
    , ctxCanWrite
    , ctxCanReadRow
    , ctxCanWriteRow
    , ctxCanSomeRow
    , ctxHasRole

      -- * Audit helpers
    , ctxRevisionMeta
    , ctxAudit

      -- * Accessors
    , ctxUserId
    ) where

import Data.Proxy (Proxy (..))
import Data.Text (Text)
import Data.Time.Clock (UTCTime)
import Database.Persist (Key, ToBackendKey)
import Database.Persist.Sql (SqlBackend)

import qualified Db.Versioned
import qualified DbAuth
import qualified AuthModel

-- | The authenticated request context.
--
-- SECURITY INVARIANTS:
--   * 'ctxActor' is never constructed by hand in production - it comes
--     from 'DbAuth.loadActor' via the session
--   * 'ctxIp' is derived from the trusted proxy header or socket
--   * 'ctxNow' is captured once at request start (consistent timestamps)
data RequestContext = RequestContext
    { ctxActor :: DbAuth.Actor
      -- ^ The authenticated actor with effective permissions
    , ctxIp :: Text
      -- ^ Client IP for audit trail (from X-Forwarded-For or socket)
    , ctxNow :: UTCTime
      -- ^ Request start time (consistent across the request)
    }

-- | Construct a RequestContext (for testing or explicit construction).
mkContext :: DbAuth.Actor -> Text -> UTCTime -> RequestContext
mkContext actor ip now = RequestContext
    { ctxActor = actor
    , ctxIp = ip
    , ctxNow = now
    }

-- | The actor's user ID (for audit trail).
ctxUserId :: RequestContext -> Key AuthModel.User
ctxUserId = DbAuth.actorUserId . ctxActor

-- | Can the actor read ANY row of this entity?
-- Uses table-level grant check.
ctxCanRead :: RequestContext -> Text -> Bool
ctxCanRead ctx entity =
    DbAuth.can (ctxActor ctx) DbAuth.ActRead (DbAuth.Target entity Nothing Nothing)

-- | Can the actor write ANY row of this entity?
ctxCanWrite :: RequestContext -> Text -> Bool
ctxCanWrite ctx entity =
    DbAuth.can (ctxActor ctx) DbAuth.ActWrite (DbAuth.Target entity Nothing Nothing)

-- | Can the actor read THIS SPECIFIC row?
-- Checks row-level grants (row scope, self scope).
ctxCanReadRow
    :: (DbAuth.Protected e, ToBackendKey SqlBackend e)
    => RequestContext -> Proxy e -> Key e -> e -> Bool
ctxCanReadRow ctx p k row =
    DbAuth.can (ctxActor ctx) DbAuth.ActRead (DbAuth.targetForSaved p k row)

-- | Can the actor write THIS SPECIFIC row?
ctxCanWriteRow
    :: (DbAuth.Protected e, ToBackendKey SqlBackend e)
    => RequestContext -> Proxy e -> Key e -> e -> Bool
ctxCanWriteRow ctx p k row =
    DbAuth.can (ctxActor ctx) DbAuth.ActWrite (DbAuth.targetForSaved p k row)

-- | Can the actor access SOME row of this entity (row-scope or self-scope)?
-- Used for the route gate pass-through.
ctxCanSomeRow :: RequestContext -> DbAuth.Action -> Text -> Bool
ctxCanSomeRow ctx act entity = DbAuth.canSomeRow (ctxActor ctx) act entity

-- | Does the actor have a specific role (by name)?
ctxHasRole :: RequestContext -> Text -> Bool
ctxHasRole ctx roleName =
    any ((== roleName) . AuthModel.roleName) (DbAuth.actorRoles (ctxActor ctx))

-- | Build a RevisionMeta for audited writes (includes actor, IP, time).
ctxRevisionMeta :: RequestContext -> Maybe Text -> Db.Versioned.RevisionMeta
ctxRevisionMeta ctx note = Db.Versioned.RevisionMeta
    { Db.Versioned.rmActor = Just (ctxUserId ctx)
    , Db.Versioned.rmAt = ctxNow ctx
    , Db.Versioned.rmNote = note
    , Db.Versioned.rmIp = Just (ctxIp ctx)
    }

-- | The audited-write context of a request: the actor, the request
-- time and the client IP, bundled for the Db-layer audited writes that
-- take 'Db.Versioned.AuditCtx'.
ctxAudit :: RequestContext -> Db.Versioned.AuditCtx
ctxAudit ctx = Db.Versioned.AuditCtx
    { Db.Versioned.acActor = Just (ctxUserId ctx)
    , Db.Versioned.acAt = ctxNow ctx
    , Db.Versioned.acIp = Just (ctxIp ctx)
    }
