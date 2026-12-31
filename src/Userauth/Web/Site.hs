{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeOperators #-}
-- | The application-side wiring the generic user-admin pages need: the
-- 'UserAdminSite' typeclass, the library-side counterpart of the host
-- application's own site class.
--
-- The login/logout, account, user, role, group and audit pages live in
-- this library ("Userauth.Web.*") and are parameterized over this
-- class: an application provides the route constructors of its own
-- @config/routes@ (host apps can expose the shared pages at identical route
-- paths), its nav-chrome layout, its login throttle state, its way of
-- loading the authenticated actor / request context / client IP, and the
-- app-specific link resolvers of the audit page ('uaEntityRoute',
-- 'uaRevisionRoute') and of the user-create subject picker
-- ('uaSubjectOptions'). Everything else - the auth foundation, the
-- permission checks, the audit writes - is the library's own, one
-- implementation shared by every app.
--
-- The class is documented at the point of the instance: each host app's
-- context module carries its wiring.
module Userauth.Web.Site
    ( UserAdminSite (..)
    ) where

import Data.IORef (IORef)
import Data.Int (Int64)
import qualified Data.Map.Strict as Map
import Data.Text (Text)
import Database.Persist.Sql (SqlBackend)
import Yesod.Core (HandlerFor, Html, Route, WidgetFor, Yesod)
import Yesod.Persist (YesodPersist (..), YesodPersistBackend)

import qualified Auth
import qualified AuthModel
import qualified DbAuth
import Web.Context (RequestContext)

-- | The per-app wiring of the shared user-admin pages: the routes of the
-- app's own @config/routes@, the app nav-chrome layout, the login
-- throttle, the request-scoped readers, and the three app-specific link
-- resolvers. The shared handlers run DB actions through 'runDB' via the
-- 'YesodPersist' superclass constraint.
class (Yesod site, YesodPersist site, YesodPersistBackend site ~ SqlBackend)
    => UserAdminSite site where
    -- * the routes of the shared pages (identical paths in every app)

    -- | the login page (GET + POST)
    uaLoginRoute :: Route site
    -- | the logout action (POST)
    uaLogoutRoute :: Route site
    -- | the home page
    uaHomeRoute :: Route site
    -- | the account self-service page
    uaAccountRoute :: Route site
    -- | the password-change page
    uaAccountPasswordRoute :: Route site
    -- | the TOTP-enrollment page
    uaAccountTotpRoute :: Route site
    -- | the users list
    uaUsersRoute :: Route site
    -- | the user creation page (GET + POST)
    uaUserNewRoute :: Route site
    -- | the user detail page
    uaUserRoute :: AuthModel.UserId -> Route site
    -- | the admin password-reset page of one user (GET + POST)
    uaUserPasswordRoute :: AuthModel.UserId -> Route site
    -- | the user delete action (POST)
    uaUserDeleteRoute :: AuthModel.UserId -> Route site
    -- | the role-assignment action of one user (POST)
    uaUserRolesRoute :: AuthModel.UserId -> Route site
    -- | the grant-creation action of one user (POST)
    uaUserGrantNewRoute :: AuthModel.UserId -> Route site
    -- | the grant-removal action of one user (POST)
    uaUserGrantDeleteRoute :: AuthModel.UserId -> AuthModel.AuthGrantId -> Route site
    -- | the roles list
    uaRolesRoute :: Route site
    -- | the role creation page (GET + POST)
    uaRoleNewRoute :: Route site
    -- | the role edit page (GET + POST)
    uaRoleEditRoute :: AuthModel.RoleId -> Route site
    -- | the grant-creation action of one role (POST)
    uaRoleGrantNewRoute :: AuthModel.RoleId -> Route site
    -- | the grant-removal action of one role (POST)
    uaRoleGrantDeleteRoute :: AuthModel.RoleId -> AuthModel.AuthGrantId -> Route site
    -- | the groups admin list (GET + POST)
    uaGroupsRoute :: Route site
    -- | the group detail page
    uaGroupRoute :: AuthModel.GroupId -> Route site
    -- | the group rename action (POST)
    uaGroupRenameRoute :: AuthModel.GroupId -> Route site
    -- | the group delete action (POST)
    uaGroupDeleteRoute :: AuthModel.GroupId -> Route site
    -- | the membership-add action of one group (POST)
    uaGroupMembersRoute :: AuthModel.GroupId -> Route site
    -- | the membership-remove action of one group (POST)
    uaGroupMemberRemoveRoute :: AuthModel.GroupId -> AuthModel.UserId -> Route site
    -- | the audit page
    uaAuditRoute :: Route site

    -- * the app wiring

    -- | The app nav-chrome layout the shared pages render in
    -- ('defaultLayout' of the app).
    uaLayout :: WidgetFor site () -> HandlerFor site Html
    -- | The failed-login throttle state of the app (the login page is
    -- throttled per ident, see "Auth").
    uaThrottle :: site -> IORef (Map.Map Text Auth.ThrottleState)
    -- | The handler-side auth gate: the logged-in actor, or a redirect
    -- to the login page.
    uaRequireActor :: HandlerFor site DbAuth.Actor
    -- | The client IP of the request (the trusted proxy header or the
    -- socket address), used by 'uaWithContext' and the audit trail.
    uaRequestIp :: HandlerFor site Text
    -- | The full authenticated request context (required: each app
    -- builds it its own way - the lib glue
    -- 'Userauth.Web.Context.uaWithContext' is one such wiring).
    uaRequestContext :: HandlerFor site RequestContext
    -- | The client IP for audit outside of a 'RequestContext' (e.g. the
    -- login page itself).
    uaClientIp :: HandlerFor site Text
    -- | The app's auth registry: the entity names accepted in grant rows
    -- (the library's 'DbAuth.libraryEntities' plus the app's own
    -- 'DbAuth.Protected' entities) and the self-capable entities. The
    -- entity options of the shared grant forms come from this accessor -
    -- no hardcoded entity list lives in this library: each host app
    -- supplies its own registry.
    uaAuthRegistry :: site -> DbAuth.AuthRegistry
    -- | The issuer label of the otpauth:\/\/ URIs the app's TOTP pages
    -- generate (the account label in the authenticator app, see
    -- 'Auth.otpauthUriWithIssuer'). Required: the library owns no app
    -- name - each host app sets its own (the library default is
    -- 'Auth.defaultTotpIssuer').
    uaTotpIssuer :: site -> Text
    -- | The day-preset options of the shared date-range inputs, resolved
    -- by the application against today: @(param value, concrete
    -- yyyy-mm-dd day, label)@ triples - the input of
    -- 'Userauth.Web.Widgets.dateRangeInputs' and the server-side
    -- fallback of its client-side preset fill. Default: no presets
    -- (plain date inputs only).
    uaDayPresetOptions :: HandlerFor site [(Text, Text, Text)]
    uaDayPresetOptions = pure []

    -- * the app-specific link resolvers

    -- | The list/management page of an entity name, for the audit
    -- entity column (Nothing = no management page for that entity).
    uaEntityRoute :: Text -> Maybe (Route site)
    -- | The read-only revision-view page an audit entry points at:
    -- the entity name plus the revision row id. A handler because the
    -- revision tables are app-owned (DB lookups to find the parent row
    -- of the revision); Nothing = no revision view for that entity.
    uaRevisionRoute :: Text -> Int64 -> HandlerFor site (Maybe (Route site))
    -- | The subject picker of the user-create page: the rows the new
    -- user may be linked to (label, subject), visible to the acting
    -- user. Empty = the picker is hidden (the app has no linkable
    -- subjects).
    uaSubjectOptions :: HandlerFor site [(Text, DbAuth.Subject)]
