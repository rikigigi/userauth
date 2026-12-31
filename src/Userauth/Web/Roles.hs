{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE QuasiQuotes #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE FlexibleContexts #-}
-- | The shared role administration pages, the site-polymorphic move of a
-- host application's former role pages into
-- this library: the roles list (\/roles: name, description, the pattern
-- flags, member/grant counts, edit link), the role creation (\/roles\/new)
-- and the role edit (\/roles\/#RoleId\/edit: the pattern flags
-- readAll\/writeAll\/selfRead\/selfWrite, the members count and the role's
-- grant add\/delete through the shared grant form of
-- "Userauth.Web.Grants").
--
-- The role tables ('AuthModel.Role' \/ 'UserRole' \/ 'AuthGrant') are
-- lib-owned, so the pages are fully generic: they run through the
-- 'UserAdminSite' route methods, 'uaLayout' and 'uaWithContext', read
-- through the authorized query builder, and write through the audited
-- 'Db.Roles' functions with the request context ('uaRequestContext' via
-- 'uaWithContext').
--
-- SECURITY: every handler runs under 'uaWithContext' + the authorized
-- query builder (fail-closed); the create/edit POSTs re-check the Role
-- write permission ('requirePermission') and 'canEditRoleFlags'
-- (privilege escalation prevention: a raised pattern flag adds a
-- wildcard grant, so it must be covered by the acting user's own
-- grants - a delegated role manager must not be able to create or
-- promote an admin role); the grant creation re-checks
-- 'requireCanGrant'; the audited write path ('Db.Roles') checks every
-- permission again (defense in depth).
module Userauth.Web.Roles
    ( -- * the pages
      getRolesR
    , getRoleNewR
    , postRoleNewR
    , getRoleEditR
    , postRoleEditR
    , postRoleGrantNewR
    , postRoleGrantDeleteR

      -- * the forms
    , RoleForm (..)
    , RoleEditForm (..)

      -- * the pure parts (unit-tested in WebRolesSpec)
    , RoleRow (..)
    , mkRoleRows
    , roleFlagsText
    , validateRoleName
    , newRoleRecord
    , clearedFlagsRole
    , applyRoleEdit
    ) where

import Data.Function ((&))
import Data.List (sortOn)
import Data.Maybe (fromMaybe)
import Data.Proxy (Proxy (..))
import Data.Text (Text)
import qualified Data.Text as T
import Data.Time.Clock (UTCTime)
import Database.Persist (Entity (..), (==.))
import Text.Shakespeare.I18N (RenderMessage)
import Yesod.Core
    ( HandlerFor
    , Html
    , Route
    , WidgetFor
    , getYesod
    , notFound
    , redirect
    , setMessage
    , toHtml
    , whamlet
    )
import Yesod.Form
    ( Enctype
    , FormMessage
    , FormResult (..)
    , MForm
    , aopt
    , areq
    , checkBoxField
    , generateFormPost
    , renderDivs
    , runFormPost
    , textField
    )
import Yesod.Persist (runDB)

import qualified AuthModel
import qualified Db.Roles
import qualified DbAuth
import Userauth.Web.Context (ctxAudit, ctxNow, uaWithContext)
import Userauth.Web.Format (tshow)
import Userauth.Web.Grants (GrantForm (..), grantFormW, grantScopeOf, uaGrantEntityOptions)
import Userauth.Web.Site (UserAdminSite (..))
import Userauth.Web.Widgets (csrfTokenInputW)
import Web.CrudPermissions (canEditRoleFlags)
import Web.Query (build, buildOne, selectAll, selectBy)
import Web.Table (Col (..), SortVal (..), showCol, tableWidget, textCol)
import Web.Validation
    ( ValidationError (..)
    , requireCanGrant
    , requirePermission
    , validateWith
    )

-- ------------------------------------------------------------------- list

-- | One row of the role list.
data RoleRow = RoleRow
    { rrEnt :: Entity AuthModel.Role
    , rrMembers :: Int
    , rrGrants :: Int
    }
    deriving (Eq, Show)

-- | The list rows: the roles sorted by name, each with its member and
-- grant counts (the memberships and the role's AuthGrant rows). Pure.
mkRoleRows
    :: [Entity AuthModel.Role]
    -> [Entity AuthModel.UserRole]
    -> [Entity AuthModel.AuthGrant]
    -> [RoleRow]
mkRoleRows roleEnts memberEnts grantEnts =
    [ RoleRow e
        (length [() | Entity _ m <- memberEnts, AuthModel.userRoleRoleId m == entityKey e])
        (length [() | Entity _ g <- grantEnts, AuthModel.authGrantRoleId g == Just (entityKey e)])
    | e <- sortOn (AuthModel.roleName . entityVal) roleEnts
    ]

-- | The flags column: the set pattern flags, comma separated, in the
-- fixed order readAll, writeAll, selfRead, selfWrite. Pure.
roleFlagsText :: AuthModel.Role -> Text
roleFlagsText r =
    T.intercalate ","
        [ f | (f, on) <-
                [ ("readAll", AuthModel.roleReadAll r)
                , ("writeAll", AuthModel.roleWriteAll r)
                , ("selfRead", AuthModel.roleSelfRead r)
                , ("selfWrite", AuthModel.roleSelfWrite r)
                ]
        , on
        ]

-- | The columns of the roles list.
roleCols :: UserAdminSite site => [Col site RoleRow]
roleCols =
    [ textCol "name" "Name" (AuthModel.roleName . entityVal . rrEnt)
    , textCol "description" "Description" (fromMaybe "" . AuthModel.roleDescription . entityVal . rrEnt)
    , textCol "flags" "Flags" (roleFlagsText . entityVal . rrEnt)
    , showCol "members" "Members" rrMembers
    , showCol "grants" "Grants" rrGrants
    , Col "" "" (const (VText "")) $ \r ->
        [whamlet|<a href=@{uaRoleEditRoute (entityKey (rrEnt r))}>edit|]
    ]

-- | The roles list page.
--
-- SECURITY: Uses 'uaWithContext' + the authorized query builder.
getRolesR :: forall site. UserAdminSite site => HandlerFor site Html
getRolesR = uaWithContext $ \ctx -> do
    (roleEnts, memberEnts, grantEnts) <- runDB $ (,,)
        <$> build (selectAll ctx (Proxy :: Proxy AuthModel.Role))
        <*> build (selectAll ctx (Proxy :: Proxy AuthModel.UserRole))
        <*> build (selectAll ctx (Proxy :: Proxy AuthModel.AuthGrant))
    let rows = mkRoleRows roleEnts memberEnts grantEnts
    uaLayout
        [whamlet|
            <h1 .page-title>Roles (#{length rows})
            <p .actions>
                <a href=@{uaRoleNewRoute}>New role</a>
                · <a href=@{uaUsersRoute}>Users</a>
            <p .text-muted>
                The pattern flags expand to implicit wildcard grants at
                check time; the fine-grained rows are the AuthGrants of
                each role.
            ^{tableWidget roleCols rows}
        |]

-- ------------------------------------------------------------ role create

-- | The creation form: the name (unique) plus the pattern flags.
data RoleForm = RoleForm
    { rfName :: Text
    , rfDescription :: Maybe Text
    , rfReadAll :: Bool
    , rfWriteAll :: Bool
    , rfSelfRead :: Bool
    , rfSelfWrite :: Bool
    }

-- | The role creation form widget (prefilled when editing): f1 name,
-- f2 description, f3..f6 the pattern flags.
roleFormW
    :: RenderMessage site FormMessage
    => Maybe AuthModel.Role
    -> Html
    -> MForm (HandlerFor site) (FormResult RoleForm, WidgetFor site ())
roleFormW prefill = renderDivs $
    let p :: (AuthModel.Role -> a) -> a -> a
        p f d = maybe d f prefill
    in RoleForm
        <$> areq textField "Name" (Just (p AuthModel.roleName ""))
        <*> aopt textField "Description" (Just (p AuthModel.roleDescription Nothing))
        <*> areq checkBoxField "Read all (read every table)" (Just (p AuthModel.roleReadAll False))
        <*> areq checkBoxField "Write all (write every table)" (Just (p AuthModel.roleWriteAll False))
        <*> areq checkBoxField "Self read (read the own rows)" (Just (p AuthModel.roleSelfRead False))
        <*> areq checkBoxField "Self write (write the own rows)" (Just (p AuthModel.roleSelfWrite False))

-- | The edit form of an existing role: the name is its unique key and
-- stays fixed; the description and the pattern flags are edited.
data RoleEditForm = RoleEditForm
    { refDescription :: Maybe Text
    , refReadAll :: Bool
    , refWriteAll :: Bool
    , refSelfRead :: Bool
    , refSelfWrite :: Bool
    }

-- | The role edit form widget: f1 description, f2..f5 the pattern flags.
roleEditFormW
    :: RenderMessage site FormMessage
    => AuthModel.Role
    -> Html
    -> MForm (HandlerFor site) (FormResult RoleEditForm, WidgetFor site ())
roleEditFormW role = renderDivs $
    RoleEditForm
        <$> aopt textField "Description" (Just (AuthModel.roleDescription role))
        <*> areq checkBoxField "Read all (read every table)" (Just (AuthModel.roleReadAll role))
        <*> areq checkBoxField "Write all (write every table)" (Just (AuthModel.roleWriteAll role))
        <*> areq checkBoxField "Self read (read the own rows)" (Just (AuthModel.roleSelfRead role))
        <*> areq checkBoxField "Self write (write the own rows)" (Just (AuthModel.roleSelfWrite role))

-- | The validation of a posted role name: the stripped name, or a
-- user-facing error when it is empty. Pure.
validateRoleName :: Text -> Either Text Text
validateRoleName raw =
    let name = T.strip raw
    in if T.null name then Left "The name must not be empty" else Right name

-- | The role record a creation would write: the stripped name, the
-- form's description and flags, created\/updated at the request time.
-- Pure.
newRoleRecord :: UTCTime -> RoleForm -> AuthModel.Role
newRoleRecord now rf = AuthModel.Role
    { AuthModel.roleName = T.strip (rfName rf)
    , AuthModel.roleDescription = rfDescription rf
    , AuthModel.roleReadAll = rfReadAll rf
    , AuthModel.roleWriteAll = rfWriteAll rf
    , AuthModel.roleSelfRead = rfSelfRead rf
    , AuthModel.roleSelfWrite = rfSelfWrite rf
    , AuthModel.roleCreatedAt = now
    , AuthModel.roleUpdatedAt = now
    }

-- | The role with all four pattern flags cleared: the \"before\" value of
-- the 'canEditRoleFlags' check at creation (creation = every set flag is
-- a raise). Pure.
clearedFlagsRole :: AuthModel.Role -> AuthModel.Role
clearedFlagsRole r = r
    { AuthModel.roleReadAll = False
    , AuthModel.roleWriteAll = False
    , AuthModel.roleSelfRead = False
    , AuthModel.roleSelfWrite = False
    }

-- | Apply an edit form to a role record: the description and the pattern
-- flags change, the name (the unique key) and the timestamps stay.
-- Pure ('Db.Roles.updateRole' bumps 'roleUpdatedAt' on write).
applyRoleEdit :: AuthModel.Role -> RoleEditForm -> AuthModel.Role
applyRoleEdit role rf = role
    { AuthModel.roleDescription = refDescription rf
    , AuthModel.roleReadAll = refReadAll rf
    , AuthModel.roleWriteAll = refWriteAll rf
    , AuthModel.roleSelfRead = refSelfRead rf
    , AuthModel.roleSelfWrite = refSelfWrite rf
    }

-- | The role creation page wrapper.
roleNewPage :: UserAdminSite site => WidgetFor site () -> Enctype -> HandlerFor site Html
roleNewPage widget enctype =
    uaLayout
        [whamlet|
            <h1 .page-title>New role
            <p><a href=@{uaRolesRoute}>Back to the roles</a>
            <form method=post action=@{uaRoleNewRoute} enctype=#{enctype}>
                ^{widget}
                <button .btn .btn-sm .btn-primary>Create
        |]

-- | The role creation form (GET).
--
-- SECURITY: Uses 'uaWithContext'. Route gate checks Role write permission.
getRoleNewR
    :: forall site. (UserAdminSite site, RenderMessage site FormMessage)
    => HandlerFor site Html
getRoleNewR = uaWithContext $ \_ -> do
    (widget, enctype) <- generateFormPost (roleFormW Nothing)
    roleNewPage widget enctype

-- | The role creation form submission (POST).
--
-- SECURITY: Uses 'uaWithContext' + 'requirePermission "Role"' validation,
-- and 'canEditRoleFlags' (creation = every set pattern flag is a raise:
-- the wildcard grants they add must be covered by the acting user's own
-- grants - a delegated role manager must not be able to create an
-- admin role).
-- The DB layer ('Db.Roles.createRole') checks write permission and audits.
postRoleNewR
    :: forall site. (UserAdminSite site, RenderMessage site FormMessage)
    => HandlerFor site Html
postRoleNewR = uaWithContext $ \ctx -> do
    ((result, widget), enctype) <- runFormPost (roleFormW Nothing)
    case result of
        FormSuccess rf -> case validateRoleName (rfName rf) of
            Left err -> do
                setMessage (toHtml err)
                roleNewPage widget enctype
            Right name -> do
                case validateWith [requirePermission "Role" DbAuth.ActWrite] ctx rf of
                    Left (ValidationError errMsg) -> do
                        setMessage (toHtml errMsg)
                        roleNewPage widget enctype
                    Right _ -> do
                        -- SECURITY: canEditRoleFlags - privilege escalation
                        -- prevention: the same raise rule as the role edit
                        -- (creation = every set flag is a raise).
                        let newRole = newRoleRecord (ctxNow ctx) rf
                            beforeRole = clearedFlagsRole newRole
                        if not (canEditRoleFlags ctx beforeRole newRole)
                            then do
                                setMessage "You cannot raise this role's pattern flags beyond your own permissions"
                                roleNewPage widget enctype
                            else do
                                created <-
                                    runDB
                                        (Db.Roles.createRole (ctxAudit ctx)
                                            name (rfDescription rf)
                                            (rfReadAll rf) (rfWriteAll rf) (rfSelfRead rf) (rfSelfWrite rf))
                                case created of
                                    Left err -> do
                                        setMessage (toHtml err)
                                        roleNewPage widget enctype
                                    Right _ -> do
                                        setMessage "Role created"
                                        redirect (uaRolesRoute :: Route site)
        _ -> do
            setMessage "Invalid form"
            roleNewPage widget enctype

-- ------------------------------------------------------------ role edit

-- | The role edit page (GET): the pattern-flags form, the members count
-- and the role's grants (table + shared add form).
--
-- SECURITY: Uses 'uaWithContext' + the authorized query builder
-- (fail-closed).
getRoleEditR
    :: forall site
    . (UserAdminSite site, RenderMessage site FormMessage)
    => AuthModel.RoleId
    -> HandlerFor site Html
getRoleEditR rk = uaWithContext $ \ctx -> do
    mrole <- runDB $ buildOne (selectAll ctx (Proxy :: Proxy AuthModel.Role)) rk
    case mrole of
        Nothing -> notFound
        Just roleEnt -> do
            (memberEnts, grantEnts) <- runDB $ (,)
                <$> build (selectAll ctx (Proxy :: Proxy AuthModel.UserRole)
                    & selectBy [AuthModel.UserRoleRoleId ==. rk])
                <*> build (selectAll ctx (Proxy :: Proxy AuthModel.AuthGrant)
                    & selectBy [AuthModel.AuthGrantRoleId ==. Just rk])
            (widget, enctype) <- generateFormPost (roleEditFormW (entityVal roleEnt))
            entOpts <- uaGrantEntityOptions
            (grantW, grantE) <- generateFormPost (grantFormW entOpts)
            uaLayout
                [whamlet|
                    <h1 .page-title>Edit role #{AuthModel.roleName (entityVal roleEnt)}
                    <p .actions>
                        <a href=@{uaRolesRoute}>Back to the roles</a>
                    <h2 .section-title>Pattern flags
                    <form method=post action=@{uaRoleEditRoute rk} enctype=#{enctype}>
                        ^{widget}
                        <button .btn .btn-sm .btn-primary>Save
                    <h2 .section-title>Members (#{length memberEnts})
                    $if null memberEnts
                        <p .text-muted>none
                    $else
                        <p .text-muted>
                            Members are assigned from the page of each user.
                    <h2 .section-title>Grants (#{length grantEnts})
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
                                        <form method=post action=@{uaRoleGrantDeleteRoute rk gk}>
                                            ^{csrfTokenInputW}
                                            <button .btn .btn-sm .btn-primary>Remove
                    <h3 .subsection-title>Add a grant
                    <form method=post action=@{uaRoleGrantNewRoute rk} enctype=#{grantE}>
                        ^{grantW}
                        <button .btn .btn-sm .btn-primary>Add
                |]

-- | The role edit form submission (POST).
--
-- SECURITY: Uses 'uaWithContext' + 'requirePermission "Role"' validation,
-- and 'canEditRoleFlags': pattern flags may only be raised (False to
-- True) when the wildcard grants they add are covered by the acting
-- user's own grants - a delegated role manager must not be able to
-- turn its role into an admin role.
-- The DB layer ('Db.Roles.updateRole') checks write permission and audits.
postRoleEditR
    :: forall site
    . (UserAdminSite site, RenderMessage site FormMessage)
    => AuthModel.RoleId
    -> HandlerFor site Html
postRoleEditR rk = uaWithContext $ \ctx -> do
    mrole <- runDB $ buildOne (selectAll ctx (Proxy :: Proxy AuthModel.Role)) rk
    case mrole of
        Nothing -> notFound
        Just (Entity _ role) -> do
            ((result, widget), enctype) <- runFormPost (roleEditFormW role)
            case result of
                FormSuccess rf -> do
                    case validateWith [requirePermission "Role" DbAuth.ActWrite] ctx rf of
                        Left (ValidationError errMsg) -> do
                            setMessage (toHtml errMsg)
                            redirect (uaRoleEditRoute rk :: Route site)
                        Right _ -> do
                            let newRole = applyRoleEdit role rf
                            if not (canEditRoleFlags ctx role newRole)
                                then do
                                    setMessage "You cannot raise this role's pattern flags beyond your own permissions"
                                    redirect (uaRoleEditRoute rk :: Route site)
                                else do
                                    runDB
                                        (Db.Roles.updateRole (ctxAudit ctx) rk newRole)
                                    setMessage "Role saved"
                                    redirect (uaRoleEditRoute rk :: Route site)
                _ -> do
                    setMessage "Invalid form"
                    uaLayout
                        [whamlet|
                            <h1 .page-title>Edit role
                            <form method=post action=@{uaRoleEditRoute rk} enctype=#{enctype}>
                                ^{widget}
                                <button .btn .btn-sm .btn-primary>Save
                        |]

-- ------------------------------------------------------------ role grants

-- | Create a grant for a role (POST).
--
-- SECURITY: Uses 'uaWithContext' + 'requireCanGrant' (privilege escalation
-- prevention: cannot grant a permission you don't have). The DB layer
-- ('Db.Roles.createGrant') checks AuthGrant write permission, validates
-- the entity against the app's registry ('uaAuthRegistry') and audits the
-- creation.
postRoleGrantNewR
    :: forall site
    . (UserAdminSite site, RenderMessage site FormMessage)
    => AuthModel.RoleId
    -> HandlerFor site Html
postRoleGrantNewR rk = uaWithContext $ \ctx -> do
    mrole <- runDB $ buildOne (selectAll ctx (Proxy :: Proxy AuthModel.Role)) rk
    case mrole of
        Nothing -> notFound
        Just _ -> do
            entOpts <- uaGrantEntityOptions
            ((result, _widget), _enctype) <- runFormPost (grantFormW entOpts)
            case result of
                FormSuccess gf -> case grantScopeOf gf of
                    Left err -> do
                        setMessage (toHtml err)
                        redirect (uaRoleEditRoute rk :: Route site)
                    Right scope -> do
                        let action = if gfWrite gf then DbAuth.ActWrite else DbAuth.ActRead
                            grantValidator = requireCanGrant (gfEntity gf) action
                        case validateWith [grantValidator] ctx gf of
                            Left (ValidationError errMsg) -> do
                                setMessage (toHtml errMsg)
                                redirect (uaRoleEditRoute rk :: Route site)
                            Right _ -> do
                                registry <- uaAuthRegistry <$> getYesod
                                created <-
                                    runDB
                                        (Db.Roles.createGrant registry (ctxAudit ctx)
                                            (Db.Roles.GranteeRole rk) (gfEntity gf) scope (gfRead gf) (gfWrite gf))
                                case created of
                                    Left err -> setMessage (toHtml err)
                                    Right _ -> setMessage "Grant added"
                                redirect (uaRoleEditRoute rk :: Route site)
                _ -> do
                    setMessage "Invalid form"
                    redirect (uaRoleEditRoute rk :: Route site)

-- | Delete a grant from a role (POST).
--
-- SECURITY: Uses 'uaWithContext'. The grant must belong to the role in the
-- URL. The DB layer ('Db.Roles.removeGrant') checks AuthGrant write
-- permission and audits the removal.
postRoleGrantDeleteR
    :: forall site
    . UserAdminSite site
    => AuthModel.RoleId
    -> AuthModel.AuthGrantId
    -> HandlerFor site Html
postRoleGrantDeleteR rk gk = uaWithContext $ \ctx -> do
    mg <- runDB $ buildOne (selectAll ctx (Proxy :: Proxy AuthModel.AuthGrant)) gk
    case mg of
        Nothing -> notFound
        Just (Entity _ g)
            | AuthModel.authGrantRoleId g /= Just rk -> notFound
            | otherwise -> do
                runDB (Db.Roles.removeGrant (ctxAudit ctx) gk)
                setMessage "Grant removed"
                redirect (uaRoleEditRoute rk :: Route site)
