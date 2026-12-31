{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE FlexibleContexts #-}
-- | The Yesod glue of the shared user-admin pages: the lib-owned session
-- key of the logged-in user and the 'uaWithContext' wrapper that builds
-- the immutable 'Web.Context.RequestContext' from the app's
-- 'UserAdminSite' wiring - the single definition replacing the duplicated
-- @withContext@ copies of the host apps (a host's own context wrapper is
-- now a re-export of 'uaWithContext').
--
-- SECURITY: 'uaWithContext' is the ONLY way the shared pages get a
-- 'RequestContext'. It loads the actor via 'uaRequireActor' (redirect to
-- the login page when anonymous), captures the client IP and the request
-- time once, and passes the immutable context to the handler.
module Userauth.Web.Context
    ( -- * the lib-owned session key
      sessionUserKey
      -- * the context glue
    , uaWithContext
    , uaWithContextFor
      -- * the request context itself
    , module Web.Context
    ) where

import Data.Int (Int64)
import Data.Text (Text)
import Data.Time.Clock (getCurrentTime)
import Database.Persist (Key, ToBackendKey)
import Database.Persist.Sql (SqlBackend, toSqlKey)
import Yesod.Core (HandlerFor, liftIO)

import Web.Context
import Userauth.Web.Site (UserAdminSite (..))

-- | The session key holding the logged-in user's database key, as text.
-- Owned by THIS library: every app reads and writes the session under
-- this one key (the value is the SQL row id of the user), so a session
-- cookie is portable across the apps of the workspace.
sessionUserKey :: Text
sessionUserKey = "_uid"

-- | Run a handler with the authenticated context.
--
-- SECURITY: This is the ONLY way to get a 'RequestContext' in a shared
-- page. It:
--   1. Loads the actor from the session ('uaRequireActor')
--   2. Redirects to the login page if no actor
--   3. Captures IP and time once
--   4. Passes the immutable context to the handler
uaWithContext
    :: UserAdminSite site
    => (RequestContext -> HandlerFor site a)
    -> HandlerFor site a
uaWithContext action = do
    actor <- uaRequireActor
    ip <- uaRequestIp
    now <- liftIO getCurrentTime
    action (mkContext actor ip now)

-- | 'uaWithContext' for handlers that also need a specific entity key
-- (the raw SQL key of the route parameter).
uaWithContextFor
    :: (UserAdminSite site, ToBackendKey SqlBackend e)
    => (RequestContext -> Key e -> HandlerFor site a)
    -> Int64
    -> HandlerFor site a
uaWithContextFor action rawKey = uaWithContext $ \ctx ->
    action ctx (toSqlKey rawKey)
