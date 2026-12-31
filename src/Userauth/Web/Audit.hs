{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE QuasiQuotes #-}
{-# LANGUAGE ScopedTypeVariables #-}
-- | The generic audit page and home feed widget of the user-admin pages,
-- moved out of the host applications into this library:
-- 'getAuditR' renders every change recorded by the Db write path
-- (filterable by entity, action and date range, the newest 200 entries
-- first), linking each entry's entity name via 'uaEntityRoute', its
-- revision via 'uaRevisionRoute' and its actor to the user page via
-- 'uaUserRoute' (cross-row navigability: every row reference links to its
-- entity's page);
-- 'uaAuditFeedW' renders the latest N entries of the home page. Both query 'AuthModel.AuditEntry' through
-- the authorized query builder ("Web.Query") with the request context.
--
-- Everything is polymorphic over the 'UserAdminSite' site type: the
-- application provides the audit route, the layout, the day presets of
-- the date-range inputs and the two link resolvers; the JSON
-- before/after rendering ('jsonText') and the date-param resolution
-- ('resolveDayParams') are pure and unit-tested in "WebAuditSpec".
module Userauth.Web.Audit
    ( getAuditR
    , uaAuditFeedW
    , auditCols
    , auditActor
    , resolveDayParams
    , jsonText
    ) where

import Control.Applicative ((<|>))
import Control.Monad (forM)
import Data.Int (Int64)
import qualified Data.Aeson as A
import qualified Data.ByteString.Lazy as BL
import Data.Function ((&))
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Maybe (catMaybes, fromMaybe, isJust)
import Data.Proxy (Proxy (..))
import Data.Text (Text)
import qualified Data.Text as T
import Data.Text.Encoding (decodeUtf8)
import Database.Persist
    ( Entity (..)
    , (==.)
    , (>=.)
    , (<.)
    )
import Database.Persist.Sql (fromSqlKey)
import Yesod.Core
    ( HandlerFor
    , Html
    , Route
    , WidgetFor
    , getRequest
    , handlerToWidget
    , reqGetParams
    , toWidget
    , whamlet
    )
import Yesod.Persist (YesodPersist (..))

import qualified AuthModel
import Userauth.Web.Context (uaWithContext)
import Userauth.Web.Format (dayRange, fmtUtc, tshow)
import Userauth.Web.Site (UserAdminSite (..))
import Userauth.Web.Widgets (dateRangeInputs)
import Web.Query (build, limit, selectAll, selectBy, sortDesc)
import Web.Table (Col (..), SortVal (..), cellText, tableWidget, textCol)

-- | The audit trail page: the newest 200 entries the actor may read,
-- filterable by entity, action and from/to day.
--
-- SECURITY: 'uaWithContext' plus the authorized query builder
-- ("Web.Query"): 'build' filters every row through the actor's grants,
-- and the revision links go through the app's 'uaRevisionRoute'.
getAuditR :: UserAdminSite site => HandlerFor site Html
getAuditR = uaWithContext $ \ctx -> do
    presets <- uaDayPresetOptions
    params <- reqGetParams <$> getRequest
    let (mfrom, mto) = resolveDayParams presets params
        entityFilter = lookup "entity" params
        actionFilter = lookup "action" params
        (mlo, mhi) = dayRange mfrom mto
        hasFilter = any isJust [mfrom, mto, entityFilter, actionFilter]
        filters =
            maybe [] (\e -> [AuthModel.AuditEntryEntity ==. e]) entityFilter
                ++ maybe [] (\a -> [AuthModel.AuditEntryAction ==. a]) actionFilter
                ++ catMaybes
                    [ (AuthModel.AuditEntryAt >=.) <$> mlo
                    , (AuthModel.AuditEntryAt <.) <$> mhi
                    ]
    entries <-
        runDB $ build
            ( selectAll ctx (Proxy :: Proxy AuthModel.AuditEntry)
                & selectBy filters
                & sortDesc AuthModel.AuditEntryId
                & limit 200
            )
    -- The read-only revision link of every entry, resolved through the
    -- app's 'uaRevisionRoute' (a handler: the revision tables are
    -- app-owned), keyed by (entity, revision row id).
    revLinks <- fmap (Map.fromList . catMaybes) $ forM entries $ \e -> do
        let ent = AuthModel.auditEntryEntity (entityVal e)
            rid = AuthModel.auditEntryRefRowId (entityVal e)
        mr <- uaRevisionRoute ent rid
        pure (fmap (\r -> ((ent, rid), r)) mr)
    uaLayout
        [whamlet|
            <h1 .page-title>Audit
            <form method=get action=@{uaAuditRoute}>
                <p .actions>
                    <input .form-control type=text name=entity value=#{fromMaybe "" entityFilter} placeholder="entity">
                    <input .form-control type=text name=action value=#{fromMaybe "" actionFilter} placeholder="action">
                    ^{dateRangeInputs presets mfrom mto}
                    <button .btn .btn-sm .btn-primary>Filter
                    $if hasFilter
                        <a href=@{uaAuditRoute}>Show all</a>
            ^{tableWidget (auditCols revLinks) entries}
        |]

-- | The home-page feed widget: the latest @n@ audit entries the actor
-- may read, newest first, the entity name linked via 'uaEntityRoute'.
--
-- SECURITY: the same 'uaWithContext' + authorized query builder as
-- 'getAuditR'.
uaAuditFeedW :: UserAdminSite site => Int -> WidgetFor site ()
uaAuditFeedW n = do
    entries <- handlerToWidget $ uaWithContext $ \ctx ->
        runDB $ build
            ( selectAll ctx (Proxy :: Proxy AuthModel.AuditEntry)
                & sortDesc AuthModel.AuditEntryId
                & limit n
            )
    toWidget
        [whamlet|
            <h2 .section-title>Latest audit entries
            $if null entries
                <p .text-muted>none yet
            $else
                <table .table .table-sm .data-table>
                    <tr>
                        <th>at
                        <th>entity
                        <th>ref
                        <th>action
                        <th>actor
                        <th>ip
                        <th>note
                    $forall e <- entries
                        <tr>
                            <td>#{tshow (AuthModel.auditEntryAt (entityVal e))}
                            <td>
                                $maybe r <- uaEntityRoute (AuthModel.auditEntryEntity (entityVal e))
                                    <a href=@{r}>#{AuthModel.auditEntryEntity (entityVal e)}
                                $nothing
                                    #{AuthModel.auditEntryEntity (entityVal e)}
                            <td>#{AuthModel.auditEntryRefKey (entityVal e)}
                            <td>#{AuthModel.auditEntryAction (entityVal e)}
                            $maybe uid <- AuthModel.auditEntryActorId (entityVal e)
                                <td>
                                    <a href=@{uaUserRoute uid}>#{auditActor (Just uid)}</a>
                            $nothing
                                <td>#{auditActor Nothing}
                            <td>#{fromMaybe "" (AuthModel.auditEntryIp (entityVal e))}
                            <td>#{fromMaybe "" (AuthModel.auditEntryNote (entityVal e))}
        |]

-- | The columns of the audit table. The leading \"view\" column links to
-- the read-only revision view the entry points at (resolved by the
-- caller through 'uaRevisionRoute' into @revLinks@); the entity column
-- links via 'uaEntityRoute'.
auditCols
    :: UserAdminSite site
    => Map (Text, Int64) (Route site)
    -> [Col site (Entity AuthModel.AuditEntry)]
auditCols revLinks =
    [ Col "" "" (const (VInt 0)) $ \e ->
        case Map.lookup (AuthModel.auditEntryEntity (entityVal e), AuthModel.auditEntryRefRowId (entityVal e)) revLinks of
            Just r -> [whamlet|<a href=@{r}>view|]
            Nothing -> cellText ""
    , Col "at" "At" (VUtc . AuthModel.auditEntryAt . entityVal) (cellText . fmtUtc . AuthModel.auditEntryAt . entityVal)
    , Col "entity" "Entity" (VText . AuthModel.auditEntryEntity . entityVal) $ \e ->
        case uaEntityRoute (AuthModel.auditEntryEntity (entityVal e)) of
            Just r -> [whamlet|<a href=@{r}>#{AuthModel.auditEntryEntity (entityVal e)}|]
            Nothing -> cellText (AuthModel.auditEntryEntity (entityVal e))
    , textCol "ref" "Ref" (AuthModel.auditEntryRefKey . entityVal)
    , textCol "action" "Action" (AuthModel.auditEntryAction . entityVal)
    -- Navigability rule: the actor (a row of the user table) links to
    -- the user's view page via 'uaUserRoute'; "-" when the actor is unknown
    , Col "actor" "Actor" (VText . auditActor . AuthModel.auditEntryActorId . entityVal) $ \e ->
        case AuthModel.auditEntryActorId (entityVal e) of
            Just uid -> [whamlet|<a href=@{uaUserRoute uid}>#{auditActor (Just uid)}</a>|]
            Nothing -> cellText (auditActor Nothing)
    , textCol "ip" "IP" (fromMaybe "" . AuthModel.auditEntryIp . entityVal)
    , textCol "note" "Note" (fromMaybe "" . AuthModel.auditEntryNote . entityVal)
    , Col "change" "Change" (VOptText . fmap (T.take 200 . tshow) . AuthModel.auditEntryBefore . entityVal) $
        \e -> case (AuthModel.auditEntryBefore (entityVal e), AuthModel.auditEntryAfter (entityVal e)) of
            (Nothing, Nothing) -> cellText "-"
            _ ->
                [whamlet|
                    <details>
                        <summary>before / after
                        $maybe bef <- AuthModel.auditEntryBefore (entityVal e)
                            <pre>diff-old #{jsonText bef}
                        $maybe aft <- AuthModel.auditEntryAfter (entityVal e)
                            <pre>diff-new #{jsonText aft}
                |]
    ]

-- | The display of the acting user of an audit entry (\"-\" when the
-- actor is unknown, e.g. a system event).
auditActor :: Maybe AuthModel.UserId -> Text
auditActor = maybe "-" (tshow . fromSqlKey)

-- | The server-side resolution of the from/to date-range params (the
-- fallback of the client-side preset fill of
-- 'Userauth.Web.Widgets.dateRangeInputs', which stays in the
-- application): a chosen preset param overrides the typed value, an
-- unknown preset value falls back to the typed value, and @?all@ opens
-- both bounds. Pure, so the audit page resolves its filters exactly like
-- the application's other list pages.
resolveDayParams
    :: [(Text, Text, Text)]  -- ^ day presets: (param value, concrete day, label)
    -> [(Text, Text)]        -- ^ the GET params of the request
    -> (Maybe Text, Maybe Text)
resolveDayParams presets params
    | isJust (lookup "all" params) = (Nothing, Nothing)
    | otherwise = (resolve "frompreset" "from", resolve "topreset" "to")
  where
    presetDays = [(v, d) | (v, d, _) <- presets]
    resolve presetKey key =
        (lookup presetKey params >>= (`lookup` presetDays)) <|> lookup key params

-- | A stored before/after snapshot as compact JSON text.
jsonText :: A.Value -> Text
jsonText = decodeUtf8 . BL.toStrict . A.encode
