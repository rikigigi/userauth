{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE QuasiQuotes #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE FlexibleContexts #-}
-- | The shared user detail pages, the site-polymorphic move of a host
-- application's former user pages into this library: the
-- detail view (\/users\/#UserId: account state, the existing
-- 'AuthModel.UserSubject' rows shown generically as entity + key, role
-- membership, direct grants, recent audit of the user), the admin
-- password reset (\/users\/#UserId\/password, which re-arms
-- @mustChangePassword@ through 'Db.Users.setUserPassword'), the
-- delete\/deactivate POST, the role-membership POST and the per-user
-- direct grant add\/delete - all through the 'UserAdminSite' route
-- methods, 'uaLayout' and 'uaWithContext'.
--
-- The grant form is the shared one of "Userauth.Web.Grants"; its entity
-- options come from the app's auth registry via 'uaAuthRegistry' (no
-- hardcoded entity list in the library).
--
-- SECURITY: every handler runs under 'uaWithContext' + the authorized
-- query builder (fail-closed); 'canModifyUser' prevents self-editing and
-- system-user editing on the page and on the roles\/grants\/password
-- writes; the delete relies on the row-write gate plus the self\/system
-- guards of 'Db.Users.deleteUser' (whose specific errors are shown);
-- 'canAssignRole' guards the role membership against privilege
-- escalation; 'requireCanGrant' guards the grant creation; the audited
-- write path re-checks every permission (defense in depth).
module Userauth.Web.UserDetail
    ( -- * the pages
      getUserR
    , postUserRolesR
    , getUserPasswordR
    , postUserPasswordR
    , postUserDeleteR
    , postUserGrantNewR
    , postUserGrantDeleteR

      -- * the pure parts (unit-tested in WebUserDetailSpec)
    , PasswordForm (..)
    , PasswordReset (..)
    , validatePasswordReset
    , parseRoleKey
    , roleMembershipDiff
    , userRefKey
    , userAuditTrail
    ) where

import Data.Function ((&))
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe, isJust)
import Data.Proxy (Proxy (..))
import Data.Text (Text)
import qualified Data.Text as T
import Database.Persist (Entity (..), (==.))
import Database.Persist.Sql (fromSqlKey, toSqlKey)
import Text.Shakespeare.I18N (RenderMessage)
import Yesod.Core
    ( HandlerFor
    , Html
    , Route
    , WidgetFor
    , getYesod
    , liftIO
    , lookupPostParams
    , notFound
    , redirect
    , setMessage
    , toHtml
    , whamlet
    )
import Yesod.Form
    ( Enctype (..)
    , FormMessage
    , FormResult (..)
    , MForm
    , aopt
    , areq
    , checkBoxField
    , generateFormPost
    , passwordField
    , renderDivs
    , runFormPost
    )
import Yesod.Persist (runDB)

import qualified Auth
import qualified AuthModel
import qualified Db.Roles
import qualified Db.Users
import qualified DbAuth
import Userauth.Web.Audit (auditActor)
import Userauth.Web.Context (ctxAudit, ctxCanWrite, ctxCanWriteRow, uaWithContext)
import Userauth.Web.Format (fmtUtc, tshow)
import Userauth.Web.Grants (GrantForm (..), grantFormW, grantScopeOf, uaGrantEntityOptions)
import Userauth.Web.Site (UserAdminSite (..))
import Userauth.Web.Users (roleNameOf, roleOptions)
import Userauth.Web.Widgets (csrfTokenInputW, multiSelectRows)
import Web.CrudPermissions (canAssignRole, canModifyUser)
import Web.Query (build, buildOne, selectAll, selectBy, sortDesc)
import Web.Validation (ValidationError (..), requireCanGrant, validateWith)

-- ---------------------------------------------------------- user detail

-- | The user detail page: the identity summary, the linked subjects
-- (entity + key, generically), the role membership form, the direct
-- grants (add + remove) and the recent audit of this user.
--
-- SECURITY: Uses 'uaWithContext' + the authorized query builder
-- (fail-closed). The 'canModifyUser' check only drives the visibility of
-- the danger zone (the POST re-checks, see 'postUserDeleteR').
getUserR
    :: forall site
    . (UserAdminSite site, RenderMessage site FormMessage)
    => AuthModel.UserId
    -> HandlerFor site Html
getUserR uid = uaWithContext $ \ctx -> do
    mu <- runDB $ buildOne (selectAll ctx (Proxy :: Proxy AuthModel.User)) uid
    case mu of
        Nothing -> notFound
        Just uent -> do
            (roleEnts, memberEnts, grantEnts, auditEnts) <- runDB $ do
                rs <- build (selectAll ctx (Proxy :: Proxy AuthModel.Role))
                ms <-
                    build (selectAll ctx (Proxy :: Proxy AuthModel.UserRole)
                        & selectBy [AuthModel.UserRoleUserId ==. uid])
                gs <-
                    build (selectAll ctx (Proxy :: Proxy AuthModel.AuthGrant)
                        & selectBy [AuthModel.AuthGrantUserId ==. Just uid])
                as <-
                    build (selectAll ctx (Proxy :: Proxy AuthModel.AuditEntry)
                        & selectBy [AuthModel.AuditEntryEntity ==. "User"]
                        & sortDesc AuthModel.AuditEntryId)
                pure (rs, ms, gs, as)
            -- the owning-subject links of the user, shown generically
            -- (entity + key): the app-specific links are the app's business
            subjects <- runDB (Db.Users.getUserSubjects uid)
            let user = entityVal uent
                mustChangePw = AuthModel.userMustChangePassword user
                totpMissing =
                    not (isJust (AuthModel.userTotpSecret user))
                        && not (AuthModel.userTotpExempt user)
                deletable = canModifyUser ctx uid user
                rOpts = roleOptions roleEnts
                currentRoles = [AuthModel.userRoleRoleId m | Entity _ m <- memberEnts]
                rolesWidget = rolesMembershipWidget rOpts currentRoles
                rolesEnctype = UrlEncoded
                trail = userAuditTrail (AuthModel.userIdent user) auditEnts
            entOpts <- uaGrantEntityOptions
            (grantW, grantE) <- generateFormPost (grantFormW entOpts)
            uaLayout
                [whamlet|
                    <h1 .page-title>#{AuthModel.userIdent user}
                    <p>
                        #{AuthModel.userDisplayName user}
                        ·
                        $if isJust (AuthModel.userPasswordHash user)
                            login enabled
                        $else
                            login disabled
                        ·
                        $if isJust (AuthModel.userTotpSecret user)
                            TOTP enabled
                        $else
                            TOTP off
                        · created #{fmtUtc (AuthModel.userCreatedAt user)}
                    $forall subj <- subjects
                        <p>Linked subject: #{DbAuth.subjectEntity subj} #{tshow (DbAuth.subjectKey subj)}
                    <p .actions>
                        <a href=@{uaUserPasswordRoute uid}>Reset password</a>
                        · <a href=@{uaUsersRoute}>All users</a>
                    $if mustChangePw
                        <p .alert .alert-warning>
                            This user must change the password at the next
                            login (nothing else is usable before that).
                    $if totpMissing
                        <p .alert .alert-warning>
                            This user has no TOTP secret yet: they must
                            enroll one from their /account page before
                            anything else is usable (the exemption is a
                            command-line-only flag).
                    $if deletable
                        <h2 .section-title>Danger zone
                        <form method=post action=@{uaUserDeleteRoute uid}>
                            ^{csrfTokenInputW}
                            <button .btn .btn-sm .btn-primary>Delete this user</button>
                        <p .text-muted>
                            The memberships and grants go away; the audit
                            trail, the runs and the revisions survive with
                            the actor set to none. Your own user and the
                            system user cannot be deleted.
                    <h2 .section-title>Roles
                    <form method=post action=@{uaUserRolesRoute uid} enctype=#{rolesEnctype}>
                        ^{csrfTokenInputW}
                        ^{rolesWidget}
                        <button .btn .btn-sm .btn-primary>Save roles
                    <h2 .section-title>Direct grants
                    <p .text-muted>
                        The permissions of this user beyond its roles:
                        the union of the role grants, the role pattern
                        flags and these rows is the effective permission set.
                    $if null grantEnts
                        <p .text-muted>none
                    $else
                        <table .table .table-sm .data-table>
                            <tr>
                                <th>Entity
                                <th>Scope
                                <th>Row key
                                <th>Read
                                <th>Write
                                <th>
                            $forall Entity gk g <- grantEnts
                                <tr>
                                    <td>#{AuthModel.authGrantEntity g}
                                    <td>#{AuthModel.authGrantScope g}
                                    <td>#{maybe "-" tshow (AuthModel.authGrantRowKey g)}
                                    <td>#{tshow (AuthModel.authGrantCanRead g)}
                                    <td>#{tshow (AuthModel.authGrantCanWrite g)}
                                    <td>
                                        <form method=post action=@{uaUserGrantDeleteRoute uid gk}>
                                            ^{csrfTokenInputW}
                                            <button .btn .btn-sm .btn-primary>Remove
                    <h3 .subsection-title>Add a grant
                    <form method=post action=@{uaUserGrantNewRoute uid} enctype=#{grantE}>
                        ^{grantW}
                        <button .btn .btn-sm .btn-primary>Add
                    <h2 .section-title>Recent audit for this user
                    <table .table .table-sm .data-table>
                        <tr>
                            <th>At
                            <th>Action
                            <th>Actor
                            <th>IP
                            <th>Note
                        $forall Entity _ a <- trail
                            <tr>
                                <td>#{fmtUtc (AuthModel.auditEntryAt a)}
                                <td>#{AuthModel.auditEntryAction a}
                                <td>#{auditActor (AuthModel.auditEntryActorId a)}
                                <td>#{fromMaybe "" (AuthModel.auditEntryIp a)}
                                <td>#{fromMaybe "" (AuthModel.auditEntryNote a)}
                |]

-- | The raw multi-select of the role membership (field f1).
rolesMembershipWidget
    :: [(Text, AuthModel.RoleId)]
    -> [AuthModel.RoleId]
    -> WidgetFor site ()
rolesMembershipWidget rOpts current =
    [whamlet|
        <p .text-muted>
            ctrl-click for multiple; saving replaces the membership.
        <select .form-select multiple name=f1 size=#{tshow multiSelectRows}>
            $forall (label, rk) <- rOpts
                $if elem rk current
                    <option value=#{tshow (fromSqlKey rk)} selected>#{label}
                $else
                    <option value=#{tshow (fromSqlKey rk)}>#{label}
    |]

-- | Parse one posted value of the f1 role multi-select (the raw SQL id).
-- Pure.
parseRoleKey :: Text -> Maybe AuthModel.RoleId
parseRoleKey v = case reads (T.unpack v) of
    [(n, "")] -> Just (toSqlKey n)
    _ -> Nothing

-- | The (removed, added) diff of a role-membership save: the memberships
-- to unassign and to assign. Pure.
roleMembershipDiff
    :: [AuthModel.RoleId]  -- ^ current memberships
    -> [AuthModel.RoleId]  -- ^ posted selection
    -> ([AuthModel.RoleId], [AuthModel.RoleId])
roleMembershipDiff current selected =
    ( [r | r <- current, r `notElem` selected]
    , [r | r <- selected, r `notElem` current]
    )

-- | The audit reference-key prefix of one user (@user:<ident>#@). Pure.
userRefKey :: AuthModel.User -> Text
userRefKey u = "user:" <> AuthModel.userIdent u <> "#"

-- | The most recent audit entries of one user (the detail-page trail):
-- the entries of the \"User\" entity whose ref key starts with the user's
-- prefix, newest first (the caller sorts), capped at 10. Pure.
userAuditTrail
    :: Text                     -- ^ the user's ident
    -> [Entity AuthModel.AuditEntry]
    -> [Entity AuthModel.AuditEntry]
userAuditTrail ident = take 10 . filter ((userRefKeyOf ident `T.isPrefixOf`) . AuthModel.auditEntryRefKey . entityVal)
  where
    userRefKeyOf i = "user:" <> i <> "#"

-- | Assign/revoke roles for a user (POST).
--
-- SECURITY: Uses 'uaWithContext' + 'canModifyUser' (prevents
-- self-role-modification = privilege escalation). Also validates
-- 'UserRole' write permission, and 'canAssignRole' per touched role: a
-- role may only be assigned or revoked when its full effective grant set
-- is covered by the acting user's own grants (the role-assignment twin of
-- the grants path's \"you cannot grant a permission you do not have
-- yourself\" - a delegated user manager must not be able to hand out or
-- strip admin). The DB layer ('Db.Roles.assignRole'/'unassignRole')
-- checks permissions again.
postUserRolesR :: forall site. UserAdminSite site => AuthModel.UserId -> HandlerFor site Html
postUserRolesR uid = uaWithContext $ \ctx -> do
    mu <- runDB $ buildOne (selectAll ctx (Proxy :: Proxy AuthModel.User)) uid
    case mu of
        Nothing -> notFound
        Just uent -> do
            if not (canModifyUser ctx uid (entityVal uent))
                then do
                    setMessage "You cannot modify this user's roles"
                    redirect (uaUserRoute uid :: Route site)
                else if not (ctxCanWrite ctx "UserRole")
                    then do
                        setMessage "You do not have permission to modify roles"
                        redirect (uaUserRoute uid :: Route site)
                    else do
                        roleEnts <- runDB $ build (selectAll ctx (Proxy :: Proxy AuthModel.Role))
                        memberEnts <-
                            runDB $ build (selectAll ctx (Proxy :: Proxy AuthModel.UserRole)
                                & selectBy [AuthModel.UserRoleUserId ==. uid])
                        let known = Map.fromList [(k, ()) | Entity k _ <- roleEnts]
                            current = [AuthModel.userRoleRoleId m | Entity _ m <- memberEnts]
                        posted <- lookupPostParams "f1"
                        let selected =
                                [ rk
                                | v <- posted
                                , Just rk <- [parseRoleKey v]
                                , rk `Map.member` known
                                ]
                            -- SECURITY: canAssignRole - privilege
                            -- escalation prevention: every touched
                            -- role (assigned or revoked) must have
                            -- its full grant set (pattern flags +
                            -- rows) covered by the actor's own
                            -- grants. The role records and grant
                            -- rows come straight from the DB
                            -- ('DbAuth.loadRoleGrantSet'), not from
                            -- the actor-filtered query: the check
                            -- must not depend on what the actor can
                            -- read. Unknown roles fail closed.
                            -- All-or-nothing: one forbidden role
                            -- rejects the whole update.
                            touched = selected ++ current
                        forbidden <- runDB $ do
                            roleGrantSet <- DbAuth.loadRoleGrantSet touched
                            pure
                                [ maybe (roleNameOf roleEnts rk) (AuthModel.roleName . fst) m
                                | rk <- touched
                                , let m = lookup rk roleGrantSet
                                , not (maybe False (\(r, gs) -> canAssignRole ctx r gs) m)
                                ]
                        case forbidden of
                            (name : _) -> do
                                setMessage (toHtml ("You cannot assign or revoke the role " <> name <> ": it has permissions you do not have yourself"))
                                redirect (uaUserRoute uid :: Route site)
                            [] -> do
                                let (toRemove, toAdd) = roleMembershipDiff current selected
                                runDB $ do
                                    mapM_ (Db.Roles.unassignRole (ctxAudit ctx) uid) toRemove
                                    mapM_ (Db.Roles.assignRole (ctxAudit ctx) uid) toAdd
                                setMessage "Roles saved"
                                redirect (uaUserRoute uid :: Route site)

-- ------------------------------------------------------------ password

-- | The reset form: typing the new password twice (they must match), or
-- just ticking the box to disable the login.
data PasswordForm = PasswordForm
    { pwfPw1 :: Maybe Text
    , pwfPw2 :: Maybe Text
    , pwfDisable :: Bool
    }

-- | The decision of a validated reset form. Pure.
data PasswordReset
    = ResetPassword Text  -- ^ the new password (to be hashed)
    | DisableLogin        -- ^ clear the password hash
    deriving (Eq, Show)

-- | The validation of the reset form: a parsed decision or a user-facing
-- error. Pure.
validatePasswordReset
    :: Maybe Text  -- ^ new password
    -> Maybe Text  -- ^ confirmation
    -> Bool        -- ^ disable-login box
    -> Either Text PasswordReset
validatePasswordReset mpw1 mpw2 disable
    | disable = Right DisableLogin
    | Just pw1 <- mpw1, Just pw2 <- mpw2 =
        if T.null pw1
            then Left "The password must not be empty"
            else if pw1 /= pw2
                then Left "The two passwords do not match"
                else Right (ResetPassword pw1)
    | otherwise =
        Left "Type the new password twice, or tick the box to disable the login"

-- | The password reset form widget (site-polymorphic): f1 new password,
-- f2 confirmation, f3 disable-login box.
passwordFormW
    :: RenderMessage site FormMessage
    => Html
    -> MForm (HandlerFor site) (FormResult PasswordForm, WidgetFor site ())
passwordFormW = renderDivs $
    PasswordForm
        <$> aopt passwordField "New password" Nothing
        <*> aopt passwordField "Confirm password" Nothing
        <*> areq checkBoxField "Disable login (clears the password)" (Just False)

-- | The password reset form (GET).
--
-- SECURITY: Uses 'uaWithContext'; the DB layer ('Db.Users.setUserPassword')
-- checks the User write permission and audits the change.
getUserPasswordR
    :: forall site
    . (UserAdminSite site, RenderMessage site FormMessage)
    => AuthModel.UserId
    -> HandlerFor site Html
getUserPasswordR uid = uaWithContext $ \ctx -> do
    mu <- runDB $ buildOne (selectAll ctx (Proxy :: Proxy AuthModel.User)) uid
    case mu of
        Nothing -> notFound
        Just uent -> do
            (widget, enctype) <- generateFormPost passwordFormW
            passwordPage uid (AuthModel.userIdent (entityVal uent)) widget enctype

-- | The password reset page wrapper.
passwordPage
    :: UserAdminSite site
    => AuthModel.UserId
    -> Text
    -> WidgetFor site ()
    -> Enctype
    -> HandlerFor site Html
passwordPage uid ident widget enctype =
    uaLayout
        [whamlet|
            <h1 .page-title>Reset password of #{ident}
            <p><a href=@{uaUserRoute uid}>Back to the user</a>
            <form method=post action=@{uaUserPasswordRoute uid} enctype=#{enctype}>
                ^{widget}
                <button .btn .btn-sm .btn-primary>Save
        |]

-- | The password reset form submission (POST).
--
-- SECURITY: Uses 'uaWithContext'. The DB layer ('Db.Users.setUserPassword')
-- checks write permission and audits the change; setting a new password
-- re-arms @mustChangePassword@ there. Credential material never reaches
-- the audit trail.
postUserPasswordR
    :: forall site
    . (UserAdminSite site, RenderMessage site FormMessage)
    => AuthModel.UserId
    -> HandlerFor site Html
postUserPasswordR uid = uaWithContext $ \ctx -> do
    mu <- runDB $ buildOne (selectAll ctx (Proxy :: Proxy AuthModel.User)) uid
    case mu of
        Nothing -> notFound
        Just uent -> do
            ((result, widget), enctype) <- runFormPost passwordFormW
            let ident = AuthModel.userIdent (entityVal uent)
            case result of
                FormSuccess pf -> case validatePasswordReset (pwfPw1 pf) (pwfPw2 pf) (pwfDisable pf) of
                    Left err -> passwordFail uid ident widget enctype err
                    Right DisableLogin -> do
                        runDB (Db.Users.setUserPassword (ctxAudit ctx) uid Nothing)
                        setMessage "Login disabled"
                        redirect (uaUserRoute uid :: Route site)
                    Right (ResetPassword pw) -> do
                        hash <- liftIO (Auth.hashPasswordText pw)
                        runDB (Db.Users.setUserPassword (ctxAudit ctx) uid (Just hash))
                        setMessage "Password saved"
                        redirect (uaUserRoute uid :: Route site)
                _ -> passwordFail uid ident widget enctype "Type the new password twice, or tick the box to disable the login"

passwordFail
    :: UserAdminSite site
    => AuthModel.UserId
    -> Text
    -> WidgetFor site ()
    -> Enctype
    -> Text
    -> HandlerFor site Html
passwordFail uid ident widget enctype err = do
    setMessage (toHtml err)
    passwordPage uid ident widget enctype

-- | Delete a user (POST).
--
-- SECURITY: Uses 'uaWithContext'. The row-level write gate stays here (a
-- clean message instead of the DB exception); the self-delete and
-- system-user guards live in 'Db.Users.deleteUser' and their specific
-- errors are shown to the actor (\"you cannot delete your own user\",
-- \"the system user cannot be deleted\"). The DB layer checks the write
-- permission again (defense in depth).
postUserDeleteR :: forall site. UserAdminSite site => AuthModel.UserId -> HandlerFor site Html
postUserDeleteR uid = uaWithContext $ \ctx -> do
    mu <- runDB $ buildOne (selectAll ctx (Proxy :: Proxy AuthModel.User)) uid
    case mu of
        Nothing -> notFound
        Just uent -> do
            if not (ctxCanWriteRow ctx (Proxy :: Proxy AuthModel.User) uid (entityVal uent))
                then do
                    setMessage "You cannot delete this user"
                    redirect (uaUserRoute uid :: Route site)
                else do
                    deleted <- runDB (Db.Users.deleteUser (ctxAudit ctx) uid)
                    case deleted of
                        Left err -> do
                            setMessage (toHtml err)
                            redirect (uaUserRoute uid :: Route site)
                        Right () -> do
                            setMessage "User deleted"
                            redirect (uaUsersRoute :: Route site)

-- --------------------------------------------------------------- grants

-- | Create a direct permission grant for a user (POST).
--
-- SECURITY: Uses 'uaWithContext' + 'canModifyUser' (prevents granting to
-- self or the system user) + 'requireCanGrant' validation (privilege
-- escalation prevention: cannot grant a permission you don't have). The
-- DB layer ('Db.Roles.createGrant') checks AuthGrant write permission,
-- validates the entity against the app's registry ('uaAuthRegistry') and
-- audits the creation.
postUserGrantNewR
    :: forall site
    . (UserAdminSite site, RenderMessage site FormMessage)
    => AuthModel.UserId
    -> HandlerFor site Html
postUserGrantNewR uid = uaWithContext $ \ctx -> do
    mu <- runDB $ buildOne (selectAll ctx (Proxy :: Proxy AuthModel.User)) uid
    case mu of
        Nothing -> notFound
        Just uent -> do
            if not (canModifyUser ctx uid (entityVal uent))
                then do
                    setMessage "You cannot modify this user's grants"
                    redirect (uaUserRoute uid :: Route site)
                else do
                    entOpts <- uaGrantEntityOptions
                    ((result, _widget), _enctype) <- runFormPost (grantFormW entOpts)
                    case result of
                        FormSuccess gf -> case grantScopeOf gf of
                            Left err -> do
                                setMessage (toHtml err)
                                redirect (uaUserRoute uid :: Route site)
                            Right scope -> do
                                let action = if gfWrite gf then DbAuth.ActWrite else DbAuth.ActRead
                                    grantValidator = requireCanGrant (gfEntity gf) action
                                case validateWith [grantValidator] ctx gf of
                                    Left (ValidationError errMsg) -> do
                                        setMessage (toHtml errMsg)
                                        redirect (uaUserRoute uid :: Route site)
                                    Right _ -> do
                                        registry <- uaAuthRegistry <$> getYesod
                                        created <-
                                            runDB
                                                (Db.Roles.createGrant registry (ctxAudit ctx)
                                                    (Db.Roles.GranteeUser uid) (gfEntity gf) scope (gfRead gf) (gfWrite gf))
                                        case created of
                                            Left err -> setMessage (toHtml err)
                                            Right _ -> setMessage "Grant added"
                                        redirect (uaUserRoute uid :: Route site)
                        _ -> do
                            setMessage "Invalid form"
                            redirect (uaUserRoute uid :: Route site)

-- | Delete a direct permission grant (POST).
--
-- SECURITY: Uses 'uaWithContext'. The grant must belong to the user in the
-- URL. The DB layer ('Db.Roles.removeGrant') checks AuthGrant write
-- permission and audits the removal.
postUserGrantDeleteR
    :: forall site
    . UserAdminSite site
    => AuthModel.UserId
    -> AuthModel.AuthGrantId
    -> HandlerFor site Html
postUserGrantDeleteR uid gk = uaWithContext $ \ctx -> do
    mg <- runDB $ buildOne (selectAll ctx (Proxy :: Proxy AuthModel.AuthGrant)) gk
    case mg of
        Nothing -> notFound
        Just (Entity _ g)
            | AuthModel.authGrantUserId g /= Just uid -> notFound
            | otherwise -> do
                runDB (Db.Roles.removeGrant (ctxAudit ctx) gk)
                setMessage "Grant removed"
                redirect (uaUserRoute uid :: Route site)
