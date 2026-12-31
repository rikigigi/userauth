{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE QuasiQuotes #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE FlexibleContexts #-}
-- | The shared users list and user-creation pages, the site-polymorphic
-- move of a host application's former user list / creation pages into
-- this library: every app exposing the
-- 'UserAdminSite' routes renders the same pages at the same paths.
--
-- The users list (/users: ident, display name, roles, login/TOTP/setup
-- state, created, details link) and the new-user form (/user/new: ident,
-- display name, initial password, roles, and the optional subject link
-- via 'uaSubjectOptions' - the picker section hides itself when the app
-- offers no linkable subjects). All queries go through the authorized
-- query builder ('Web.Query.selectAll') with the request context built
-- by 'uaWithContext'; all links go through the 'UserAdminSite' route
-- methods; the pages render through 'uaLayout'.
--
-- SECURITY: the create handler re-checks the permissions in the form
-- validators, the per-role 'canAssignRole' anti-escalation rule, and the
-- audited write path ('Db.Users.createUser' / 'Db.Roles.assignRole')
-- checks them again (defense in depth). Credential material never
-- reaches the audit trail.
module Userauth.Web.Users
    ( -- * the pages
      getUsersR
    , getUserNewR
    , postUserNewR

      -- * the pure parts (unit-tested in UsersSpec)
    , UserRow (..)
    , mkUserRows
    , roleNameOf
    , roleOptions
    , loginState
    , totpState
    , setupState
    , UserNewFormData (..)
    , userNewValidators
    ) where

import Control.Monad.IO.Class (liftIO)
import Data.List (sortOn)
import Data.Maybe (fromMaybe, isJust)
import Data.Proxy (Proxy (..))
import Data.Text (Text)
import qualified Data.Text as T
import Database.Persist (Entity (..))
import Database.Persist.Sql (fromSqlKey)
import Text.Shakespeare.I18N (RenderMessage)
import Yesod.Core
    ( HandlerFor
    , Html
    , Route
    , WidgetFor
    , redirect
    , setMessage
    , toHtml
    , whamlet
    )
import Yesod.Form
    ( AForm
    , Enctype
    , FormMessage
    , FormResult (..)
    , MForm
    , aopt
    , areq
    , generateFormPost
    , multiSelectFieldList
    , passwordField
    , renderDivs
    , runFormPost
    , selectFieldList
    , textField
    )
import Yesod.Persist (runDB)

import qualified Auth
import qualified AuthModel
import qualified Db.Roles
import qualified Db.Users
import qualified DbAuth
import Userauth.Web.Context (ctxAudit, uaWithContext)
import Userauth.Web.Format (tshow)
import Userauth.Web.Site (UserAdminSite (..))
import Userauth.Web.Widgets (multiSelectSettings)
import Web.CrudPermissions (canAssignRole)
import Web.Query (build, selectAll)
import Web.Table (Col (..), SortVal (..), tableWidget, textCol)
import Web.Validation
    ( ValidationError (..)
    , Validator
    , requireField
    , requirePermission
    , validateWith
    )

-- ---------------------------------------------------------- the users list

-- | One row of the user list: the user with the names of its roles.
data UserRow = UserRow
    { urEnt :: Entity AuthModel.User
    , urRoles :: [Text]
    }

-- | The list rows: the users sorted by ident, each with the names of its
-- roles (in membership order). Pure.
mkUserRows
    :: [Entity AuthModel.User]
    -> [Entity AuthModel.Role]
    -> [Entity AuthModel.UserRole]
    -> [UserRow]
mkUserRows userEnts roleEnts memberEnts =
    [ UserRow e (rolesOf (entityKey e))
    | e <- sortOn (AuthModel.userIdent . entityVal) userEnts
    ]
  where
    rolesOf uid =
        [ roleNameOf roleEnts (AuthModel.userRoleRoleId m)
        | Entity _ m <- memberEnts
        , AuthModel.userRoleUserId m == uid
        ]

-- | The name of a role key (the row key itself when the role is gone).
roleNameOf :: [Entity AuthModel.Role] -> AuthModel.RoleId -> Text
roleNameOf roleEnts rk =
    maybe (tshow (fromSqlKey rk)) AuthModel.roleName (lookup rk [(k, r) | Entity k r <- roleEnts])

-- | The role options of the user forms: every role, sorted by name.
roleOptions :: [Entity AuthModel.Role] -> [(Text, AuthModel.RoleId)]
roleOptions roleEnts =
    sortOn fst [ (AuthModel.roleName r, k) | Entity k r <- roleEnts ]

-- | The login state column: enabled iff a password hash is set (Nothing
-- = login disabled).
loginState :: AuthModel.User -> Text
loginState u = if isJust (AuthModel.userPasswordHash u) then "enabled" else "disabled"

-- | The TOTP state column.
totpState :: AuthModel.User -> Text
totpState u
    | isJust (AuthModel.userTotpSecret u) = "enabled"
    | AuthModel.userTotpExempt u = "exempt"
    | otherwise = "off"

-- | The setup state column (the forced-setup gate of the account flow).
setupState :: AuthModel.User -> Text
setupState u
    | AuthModel.userMustChangePassword u = "must change password"
    | not (isJust (AuthModel.userTotpSecret u)) && not (AuthModel.userTotpExempt u) = "totp missing"
    | otherwise = "ok"

-- | The columns of the users list.
userCols :: UserAdminSite site => [Col site UserRow]
userCols =
    [ textCol "ident" "Ident" (AuthModel.userIdent . entityVal . urEnt)
    , textCol "display" "Display name" (AuthModel.userDisplayName . entityVal . urEnt)
    , Col "roles" "Roles" (VText . T.intercalate ", " . urRoles) $ \r ->
        [whamlet|#{T.intercalate ", " (urRoles r)}|]
    , textCol "login" "Login" (loginState . entityVal . urEnt)
    , textCol "totp" "TOTP" (totpState . entityVal . urEnt)
    , textCol "setup" "Setup" (setupState . entityVal . urEnt)
    , textCol "created" "Created" (tshow . AuthModel.userCreatedAt . entityVal . urEnt)
    , Col "" "" (const (VText "")) $ \r ->
        [whamlet|<a href=@{uaUserRoute (entityKey (urEnt r))}>details|]
    ]

-- | The users list page.
--
-- SECURITY: Uses 'uaWithContext' + the authorized query builder. Only
-- users, roles and memberships the actor can read are shown.
getUsersR :: UserAdminSite site => HandlerFor site Html
getUsersR = uaWithContext $ \ctx -> do
    (userEnts, roleEnts, memberEnts) <- runDB $ (,,)
        <$> build (selectAll ctx (Proxy :: Proxy AuthModel.User))
        <*> build (selectAll ctx (Proxy :: Proxy AuthModel.Role))
        <*> build (selectAll ctx (Proxy :: Proxy AuthModel.UserRole))
    let rows = mkUserRows userEnts roleEnts memberEnts
    uaLayout
        [whamlet|
            <h1 .page-title>Users (#{length rows})
            <p .actions>
                <a href=@{uaUserNewRoute}>New user</a>
                · <a href=@{uaRolesRoute}>Roles</a>
            <p .text-muted>
                Passwords and TOTP secrets are never shown: they live
                only in the user row, the audit trail contains no
                credential material.
            ^{tableWidget userCols rows}
        |]

-- ---------------------------------------------------------- user creation

-- | The user creation form.
data UserNewForm = UserNewForm
    { unfIdent :: Text
    , unfDisplay :: Text
    , unfPassword :: Text
    , unfSubject :: Maybe DbAuth.Subject
    , unfRoles :: Maybe [AuthModel.RoleId]
    }

-- | The subject picker field of the creation form: a select over the
-- app's linkable subjects ('uaSubjectOptions'). When the app offers none
-- the whole section is hidden: the field is a pure 'Nothing' that
-- renders no input and consumes no form field id (the remaining fields
-- keep their order).
subjectField
    :: RenderMessage site FormMessage
    => [(Text, DbAuth.Subject)]
    -> AForm (HandlerFor site) (Maybe DbAuth.Subject)
subjectField [] = pure Nothing
subjectField opts = aopt (selectFieldList opts) "Linked subject (optional)" Nothing

-- | The user creation form widget.
userNewForm
    :: RenderMessage site FormMessage
    => [(Text, DbAuth.Subject)]
    -> [(Text, AuthModel.RoleId)]
    -> Html
    -> MForm (HandlerFor site) (FormResult UserNewForm, WidgetFor site ())
userNewForm subjOpts rOpts = renderDivs $
    UserNewForm
        <$> areq textField "Ident (login name)" Nothing
        <*> areq textField "Display name" Nothing
        <*> areq passwordField "Password" Nothing
        <*> subjectField subjOpts
        <*> aopt (multiSelectFieldList rOpts) (multiSelectSettings "Roles (ctrl-click for multiple, none = no roles)") Nothing

-- | The user creation page wrapper.
userNewPage :: UserAdminSite site => WidgetFor site () -> Enctype -> HandlerFor site Html
userNewPage widget enctype =
    uaLayout
        [whamlet|
            <h1 .page-title>New user
            <p><a href=@{uaUsersRoute}>Back to the users</a>
            <p .text-muted>
                The user logs in with the ident and this password, and
                must change it at first login. They must also enroll a
                TOTP secret themselves (from their /account page) before
                they can use anything else - the exemption is a
                command-line-only flag.
            <form method=post action=@{uaUserNewRoute} enctype=#{enctype}>
                ^{widget}
                <button .btn .btn-sm .btn-primary>Create
        |]

-- | A form payload for the validation ('Web.Validation').
data UserNewFormData = UserNewFormData
    { unfIdent' :: Text
    , unfDisplay' :: Text
    , unfPassword' :: Text
    , unfSubject' :: Maybe DbAuth.Subject
    , unfRoles' :: Maybe [AuthModel.RoleId]
    }

-- | Permission validators for user creation.
--
-- SECURITY: These validators enforce:
--   1. The ident is not empty
--   2. The actor has write permission on "User" (to create users)
--   3. The actor has write permission on "UserRole" (to assign roles)
userNewValidators :: [Validator UserNewFormData]
userNewValidators =
    [ requireField "Ident" unfIdent'
    , requirePermission "User" DbAuth.ActWrite
    , requirePermission "UserRole" DbAuth.ActWrite
    ]

-- | The user creation form (GET).
--
-- SECURITY: Uses 'uaWithContext' + the authorized query builder for the
-- role options; the subject options come from the app's
-- 'uaSubjectOptions'.
getUserNewR :: (UserAdminSite site, RenderMessage site FormMessage) => HandlerFor site Html
getUserNewR = uaWithContext $ \ctx -> do
    subjOpts <- uaSubjectOptions
    roleEnts <- runDB (build (selectAll ctx (Proxy :: Proxy AuthModel.Role)))
    (widget, enctype) <- generateFormPost (userNewForm subjOpts (roleOptions roleEnts))
    userNewPage widget enctype

-- | The user creation form submission (POST).
--
-- SECURITY: Uses 'uaWithContext' + 'Web.Validation' for the permission
-- checks:
--   * 'requirePermission "User"' - only users with User write can create
--   * 'requirePermission "UserRole"' - only users with UserRole write can
--     assign roles
--   * 'canAssignRole' per selected role - only roles whose full effective
--     grant set is covered by the actor's own grants can be given at
--     creation, same rule as the role-assignment page (privilege
--     escalation prevention; unknown roles fail closed)
--   * 'Db.Users.createUser' + 'Db.Roles.assignRole' also check
--     permissions (defense in depth)
--   * the audit trail records the actor, IP and time from the context
postUserNewR
    :: forall site
    . (UserAdminSite site, RenderMessage site FormMessage)
    => HandlerFor site Html
postUserNewR = uaWithContext $ \ctx -> do
    subjOpts <- uaSubjectOptions
    roleEnts <- runDB (build (selectAll ctx (Proxy :: Proxy AuthModel.Role)))
    ((result, widget), enctype) <- runFormPost (userNewForm subjOpts (roleOptions roleEnts))
    case result of
        FormSuccess uf
            | T.null (T.strip (unfIdent uf)) -> do
                setMessage "The ident must not be empty"
                userNewPage widget enctype
            | T.null (unfPassword uf) -> do
                setMessage "The password must not be empty"
                userNewPage widget enctype
            | otherwise -> do
                let formData = UserNewFormData
                        { unfIdent' = unfIdent uf
                        , unfDisplay' = unfDisplay uf
                        , unfPassword' = unfPassword uf
                        , unfSubject' = unfSubject uf
                        , unfRoles' = unfRoles uf
                        }
                case validateWith userNewValidators ctx formData of
                    Left (ValidationError errMsg) -> do
                        setMessage (toHtml errMsg)
                        userNewPage widget enctype
                    Right _ -> do
                        -- SECURITY: canAssignRole - privilege escalation
                        -- prevention: the roles a new user is created with
                        -- obey the same rule as the role-assignment page
                        -- (each role's full effective grant set must be
                        -- covered by the actor's own grants; unknown roles
                        -- fail closed).
                        let roleKeys = fromMaybe [] (unfRoles uf)
                        forbidden <- runDB $ do
                            roleGrantSet <- DbAuth.loadRoleGrantSet roleKeys
                            pure
                                [ maybe (roleNameOf roleEnts rk) (AuthModel.roleName . fst) m
                                | rk <- roleKeys
                                , let m = lookup rk roleGrantSet
                                , not (maybe False (\(r, gs) -> canAssignRole ctx r gs) m)
                                ]
                        case forbidden of
                            (name : _) -> do
                                setMessage (toHtml ("You cannot assign the role " <> name <> ": it has permissions you do not have yourself"))
                                userNewPage widget enctype
                            [] -> do
                                hash <- liftIO (Auth.hashPasswordText (unfPassword uf))
                                created <-
                                    runDB
                                        (Db.Users.createUser (ctxAudit ctx) "created via web" Db.Users.NewUser
                                            { Db.Users.nuIdent = T.strip (unfIdent uf)
                                            , Db.Users.nuDisplayName = unfDisplay uf
                                            , Db.Users.nuSubjects = maybe [] (:[]) (unfSubject uf)
                                            , Db.Users.nuPasswordHash = Just hash
                                            , Db.Users.nuTotpSecret = Nothing
                                            , Db.Users.nuMustChangePassword = True
                                            , Db.Users.nuTotpExempt = False
                                            })
                                case created of
                                    Left err -> do
                                        setMessage (toHtml err)
                                        userNewPage widget enctype
                                    Right uid -> do
                                        runDB
                                            (mapM_ (Db.Roles.assignRole (ctxAudit ctx) uid)
                                                (fromMaybe [] (unfRoles uf)))
                                        setMessage "User created"
                                        redirect (uaUsersRoute :: Route site)
        _ -> do
            setMessage "Invalid form"
            userNewPage widget enctype
