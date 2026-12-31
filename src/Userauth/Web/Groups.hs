{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE QuasiQuotes #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE FlexibleContexts #-}
-- | The shared groups admin pages, the site-polymorphic move of a host
-- application's former group admin pages
-- into this library: the group list with the create form (the admin
-- groups route) and the group detail page (rename, delete, the members
-- and the add-member form) over the lib-owned @Group@ \/ @UserGroup@
-- tables, read through the authorized query builder and written through
-- the audited 'Db.Groups' functions under 'uaWithContext'.
--
-- The page bodies are the pure 'Html' builders ('groupsListPage' \/
-- 'groupDetailPage'): every URL is pre-rendered by the handler and passed
-- in as 'Text', the CSRF token through the shared 'PageCtx' \/ 'csrfHidden'
-- of "Userauth.Web.Widgets" - so the response body is assertable without
-- a running site (the web layer is an executable and cannot be imported
-- by the test suites).
--
-- SECURITY: every handler runs under 'uaWithContext' + the authorized
-- query builder (fail-closed: a group the actor may not read is
-- indistinguishable from one that does not exist); the writes go through
-- the audited library ('Db.Groups'), which authorizes ('assertWrite' on
-- \"Group\" \/ \"UserGroup\") and audits again under the route gate of
-- the application.
module Userauth.Web.Groups
    ( -- * the pages
      getGroupsR
    , postGroupsR
    , getGroupR
    , postGroupRenameR
    , postGroupDeleteR
    , postGroupMembersR
    , postGroupMemberRemoveR

      -- * the pure page builders (unit-tested in WebGroupsSpec)
    , GroupsListPage (..)
    , GroupListRow (..)
    , groupsListPage
    , GroupDetailPage (..)
    , GroupMemberRow (..)
    , groupDetailPage
    , mkGroupListRows
    , mkGroupMembers
    , groupNameParam
    , memberUserKeyParam
    ) where

import Data.Function ((&))
import Data.Int (Int64)
import Data.Maybe (fromMaybe)
import Data.Proxy (Proxy (..))
import Data.Text (Text)
import qualified Data.Text as T
import Database.Persist (Entity (..), (==.))
import Database.Persist.Sql (fromSqlKey, toSqlKey)
import Text.Hamlet (shamlet)
import Yesod.Core
    ( HandlerFor
    , Html
    , Route
    , getUrlRender
    , lookupPostParam
    , notFound
    , redirect
    , setMessage
    , setTitle
    , toHtml
    , toWidget
    )
import Yesod.Persist (runDB)

import qualified AuthModel
import qualified Db.Groups
import Userauth.Web.Context (ctxAudit, uaWithContext)
import Userauth.Web.Format (tshow)
import Userauth.Web.Site (UserAdminSite (..))
import Userauth.Web.Widgets (PageCtx (..), csrfHidden, uaPageCtx)
import Web.Query (build, buildOne, selectAll, selectBy)

-- ---------------------------------------------------------- pure builders

-- | The groups admin list page.
data GroupsListPage = GroupsListPage
    { glpCtx :: PageCtx
    , glpCreateUrl :: Text
    , glpRows :: [GroupListRow]
    }

-- | One row of the group list.
data GroupListRow = GroupListRow
    { glrName :: Text
    , glrCreatedAt :: Text
    , glrMembers :: Int
    , glrDetailUrl :: Text
    }
    deriving (Eq, Show)

-- | The list rows: one per group with its member count and its
-- pre-rendered detail URL. Pure.
mkGroupListRows
    :: [Entity AuthModel.Group]
    -> [Entity AuthModel.UserGroup]
    -> (AuthModel.GroupId -> Text)  -- ^ the URL renderer of the detail route
    -> [GroupListRow]
mkGroupListRows groups memberships render =
    [ GroupListRow
        { glrName = AuthModel.groupName g
        , glrCreatedAt = tshow (AuthModel.groupCreatedAt g)
        , glrMembers = length [() | Entity _ m <- memberships, AuthModel.userGroupGroupId m == gk]
        , glrDetailUrl = render gk
        }
    | Entity gk g <- groups
    ]

-- | The pure list page body.
groupsListPage :: GroupsListPage -> Html
groupsListPage p =
    [shamlet|
        <h1 .page-title>Groups
        <p .text-muted>
            Groups carry the Unix group entries of the file-storage
            permission model: a group entry of a file (or of a storage
            backend) grants the group's members the entry's mode.
        <form method=post action=#{glpCreateUrl p}>
            ^{csrfHidden (glpCtx p)}
            name <input name=name required>
            <button .btn .btn-sm .btn-primary>New group</button>
        <h2 .section-title>The groups
        $if null (glpRows p)
            <p .text-muted>No groups yet.
        $else
            <table .table .table-sm .data-table>
                <tr>
                    <th>Name
                    <th>Created
                    <th>Members
                    <th>
                $forall r <- glpRows p
                    <tr>
                        <td><a href=#{glrDetailUrl r}>#{glrName r}</a></td>
                        <td>#{glrCreatedAt r}</td>
                        <td>#{tshow (glrMembers r)}</td>
                        <td>
    |]

-- | The group detail page of one group.
data GroupDetailPage = GroupDetailPage
    { gdpCtx :: PageCtx
    , gdpName :: Text
    , gdpCreatedAt :: Text
    , gdpRenameUrl :: Text
    , gdpDeleteUrl :: Text
    , gdpAddMemberUrl :: Text
    , -- | the current members, each with its remove-form URL
      gdpMembers :: [GroupMemberRow]
    , -- | the users selectable in the add-member form:
      -- (user key, ident / display label)
      gdpCandidates :: [(Text, Text)]
    }

-- | One member row of the detail page.
data GroupMemberRow = GroupMemberRow
    { gmrIdent :: Text
    , gmrDisplay :: Text
    , gmrRemoveUrl :: Text
    }
    deriving (Eq, Show)

-- | The member rows (with pre-rendered remove URLs) and the add-member
-- candidates of one group, split from the users and the memberships.
-- Pure.
mkGroupMembers
    :: [Entity AuthModel.User]
    -> [Entity AuthModel.UserGroup]
    -> AuthModel.GroupId
    -> (AuthModel.UserId -> Text)  -- ^ the URL renderer of the remove route
    -> ([GroupMemberRow], [(Text, Text)])
mkGroupMembers users memberships gid render =
    ( [ GroupMemberRow
            { gmrIdent = AuthModel.userIdent u
            , gmrDisplay = AuthModel.userDisplayName u
            , gmrRemoveUrl = render uk
            }
      | Entity uk u <- users
      , uk `elem` memberIds
      ]
    , [ (tshow (fromSqlKey uk), AuthModel.userIdent u <> " (" <> AuthModel.userDisplayName u <> ")")
      | Entity uk u <- users
      , uk `notElem` memberIds
      ]
    )
  where
    memberIds =
        [ AuthModel.userGroupUserId m
        | Entity _ m <- memberships
        , AuthModel.userGroupGroupId m == gid
        ]

-- | The pure detail page body.
groupDetailPage :: GroupDetailPage -> Html
groupDetailPage p =
    [shamlet|
        <h1 .page-title>Group #{gdpName p}
        <table .table .table-sm .data-table>
            <tr>
                <th>Created
                <td>#{gdpCreatedAt p}
        <form method=post action=#{gdpRenameUrl p}>
            ^{csrfHidden (gdpCtx p)}
            rename to <input name=name value=#{gdpName p} required>
            <button .btn .btn-sm .btn-primary>rename</button>
        <h2 .section-title>Members
        $if null (gdpMembers p)
            <p .text-muted>No members.</p>
        $else
            <table .table .table-sm .data-table>
                <tr>
                    <th>Ident
                    <th>Display name
                    <th>
                $forall m <- gdpMembers p
                    <tr>
                        <td>#{gmrIdent m}
                        <td>#{gmrDisplay m}
                        <td>
                            <form method=post action=#{gmrRemoveUrl m}>
                                ^{csrfHidden (gdpCtx p)}
                                <button .btn .btn-sm .btn-primary>remove</button>
        <h2 .section-title>Add a member
        <form method=post action=#{gdpAddMemberUrl p}>
            ^{csrfHidden (gdpCtx p)}
            <select .form-select name=user>
                $forall (key, label) <- gdpCandidates p
                    <option value=#{key}>#{label}
            <button .btn .btn-sm .btn-primary>add member</button>
        <h2 .section-title>Delete
        <p .text-muted>
            Removing a group deletes only its membership rows; the
            users are untouched.
        <form method=post action=#{gdpDeleteUrl p}>
            ^{csrfHidden (gdpCtx p)}
            <button .btn .btn-sm .btn-primary>delete group</button>
    |]

-- | The posted group-name parameter: the stripped name, or 'Nothing' when
-- empty (the raw form parser; pure twin of the apps' former
-- @emptyToNothing@). Pure.
groupNameParam :: Text -> Maybe Text
groupNameParam t =
    let n = T.strip t
    in if T.null n then Nothing else Just n

-- | The posted add-member user parameter: the raw SQL row key, or
-- 'Nothing' when missing or not a bare integer. Pure.
memberUserKeyParam :: Maybe Text -> Maybe Int64
memberUserKeyParam = (>>= readKey)
  where
    readKey t = case reads (T.unpack t) of
        [(v, "")] -> Just v
        _ -> Nothing

-- ---------------------------------------------------------------- handlers

-- | The group list with the create form.
--
-- SECURITY: Uses 'uaWithContext' + the authorized query builder.
getGroupsR :: forall site. UserAdminSite site => HandlerFor site Html
getGroupsR = uaWithContext $ \ctx -> do
    (groups, memberships) <- runDB $ (,)
        <$> build (selectAll ctx (Proxy :: Proxy AuthModel.Group))
        <*> build (selectAll ctx (Proxy :: Proxy AuthModel.UserGroup))
    render <- getUrlRender
    pc <- uaPageCtx
    let rows = mkGroupListRows groups memberships (\gk -> render (uaGroupRoute gk))
    uaLayout $ do
        setTitle "Admin: groups"
        toWidget
            ( groupsListPage
                GroupsListPage
                    { glpCtx = pc
                    , glpCreateUrl = render (uaGroupsRoute :: Route site)
                    , glpRows = rows
                    }
            )

-- | Create a group (the audited library write).
postGroupsR :: forall site. UserAdminSite site => HandlerFor site Html
postGroupsR = uaWithContext $ \ctx -> do
    name <- fromMaybe "" <$> lookupPostParam "name"
    case groupNameParam name of
        Nothing -> do
            setMessage "the group name is required"
            redirect (uaGroupsRoute :: Route site)
        Just n -> do
            result <-
                runDB
                    (Db.Groups.createGroup (ctxAudit ctx) n)
            case result of
                Left e -> setMessage ("group creation failed: " >> toHtml e)
                Right _ -> setMessage "group created"
            redirect (uaGroupsRoute :: Route site)

-- | The group detail: rename, delete, the members and the add-member
-- form. A group the actor may not read is indistinguishable from one
-- that does not exist.
--
-- SECURITY: Uses 'uaWithContext' + the authorized query builder.
getGroupR
    :: forall site. UserAdminSite site
    => AuthModel.GroupId
    -> HandlerFor site Html
getGroupR gid = uaWithContext $ \ctx -> do
    mgroup <- runDB $ buildOne (selectAll ctx (Proxy :: Proxy AuthModel.Group)) gid
    case mgroup of
        Nothing -> notFound
        Just (Entity gk g) -> do
            (users, memberships) <- runDB $ (,)
                <$> build (selectAll ctx (Proxy :: Proxy AuthModel.User))
                <*> build (selectAll ctx (Proxy :: Proxy AuthModel.UserGroup)
                    & selectBy [AuthModel.UserGroupGroupId ==. gid])
            render <- getUrlRender
            pc <- uaPageCtx
            let (memberRows, candidates) =
                    mkGroupMembers users memberships gid
                        (\uk -> render (uaGroupMemberRemoveRoute gk uk))
            uaLayout $ do
                setTitle (toHtml ("Admin: group " <> AuthModel.groupName g))
                toWidget
                    ( groupDetailPage
                        GroupDetailPage
                            { gdpCtx = pc
                            , gdpName = AuthModel.groupName g
                            , gdpCreatedAt = tshow (AuthModel.groupCreatedAt g)
                            , gdpRenameUrl = render (uaGroupRenameRoute gk)
                            , gdpDeleteUrl = render (uaGroupDeleteRoute gk)
                            , gdpAddMemberUrl = render (uaGroupMembersRoute gk)
                            , gdpMembers = memberRows
                            , gdpCandidates = candidates
                            }
                    )

-- | Rename the group (the audited library write).
postGroupRenameR :: forall site. UserAdminSite site => AuthModel.GroupId -> HandlerFor site Html
postGroupRenameR gid = uaWithContext $ \ctx -> do
    name <- fromMaybe "" <$> lookupPostParam "name"
    case groupNameParam name of
        Nothing -> do
            setMessage "the group name is required"
            redirect (uaGroupRoute gid :: Route site)
        Just n -> do
            result <-
                runDB
                    (Db.Groups.renameGroup (ctxAudit ctx) gid n)
            case result of
                Left e -> setMessage ("rename failed: " >> toHtml e)
                Right () -> setMessage "group renamed"
            redirect (uaGroupRoute gid :: Route site)

-- | Delete the group and its membership rows.
postGroupDeleteR :: forall site. UserAdminSite site => AuthModel.GroupId -> HandlerFor site Html
postGroupDeleteR gid = uaWithContext $ \ctx -> do
    result <-
        runDB (Db.Groups.removeGroup (ctxAudit ctx) gid)
    case result of
        Left e -> do
            setMessage ("group deletion failed: " >> toHtml e)
            redirect (uaGroupRoute gid :: Route site)
        Right () -> setMessage "group deleted"
    redirect (uaGroupsRoute :: Route site)

-- | Add a member to the group.
postGroupMembersR :: forall site. UserAdminSite site => AuthModel.GroupId -> HandlerFor site Html
postGroupMembersR gid = uaWithContext $ \ctx -> do
    muid <- memberUserKeyParam <$> lookupPostParam "user"
    case muid of
        Nothing -> do
            setMessage "the user is required"
            redirect (uaGroupRoute gid :: Route site)
        Just rawUid -> do
            let uid = toSqlKey rawUid :: AuthModel.UserId
            result <-
                runDB
                    (Db.Groups.addGroupMember
                        (ctxAudit ctx)
                        uid
                        gid)
            case result of
                Left e -> setMessage ("membership failed: " >> toHtml e)
                Right _ -> setMessage "member added"
            redirect (uaGroupRoute gid :: Route site)

-- | Remove a member (idempotent).
postGroupMemberRemoveR
    :: forall site. UserAdminSite site
    => AuthModel.GroupId
    -> AuthModel.UserId
    -> HandlerFor site Html
postGroupMemberRemoveR gid uid = uaWithContext $ \ctx -> do
    runDB
        (Db.Groups.removeGroupMember
            (ctxAudit ctx)
            uid
            gid)
    setMessage "member removed"
    redirect (uaGroupRoute gid :: Route site)
