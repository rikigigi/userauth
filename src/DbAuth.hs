{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
-- | Authorization policy: the single decision point of the application.
--
-- The model:
--
-- * Every entity has a 'Protected' instance: the entity name used in grant
--   rows and, for entities owned by a subject, how to find the owner of a
--   row ('rowOwner' \/ 'keyOwner'). With the Unix permission model,
--   a participating entity also overrides 'unixFactsOf'
--   (the default 'Nothing' marks a non-participating table).
--
-- * A user's effective permissions are the union of the grants of its
--   roles plus its direct grants ('AuthGrant' rows), plus the implicit
--   wildcard grants derived from the role pattern flags ('rolePatternGrants').
--
-- * 'can' is the verdict of that role\/Grant layer: pure, total,
--   fail-closed. 'canUnix' is the whole precedence decision of ADR-0001
--   (admin flags, then Grant, then the Unix model of a participating
--   row, then deny). A target (entity, row key, owner) matches a grant
--   when the entity matches, the action is covered (write implies read)
--   and the scope matches (table: any row; row: the specific key; self:
--   the acting user's own rows via its 'AuthModel.UserSubject' links -
--   and, on a participating table, via the Unix owner of the row).
--
-- * Enforcement lives in the write chokepoint (\"Db\") for versioned
--   entities and in the 'assertActor' \/ 'assertActorRow' \/ 'fetchList'
--   \/ 'fetchByKey' helpers for everything else. Handlers never call
--   'selectList' on protected data directly.
module DbAuth
    ( Protected (..)
    , Scope (..)
    , Action (..)
    , Target (..)
    , Grant (..)
    , Actor (..)
    , can
    , canUnix
    , canSomeRow
    , assertActor
    , assertActorUnix
    , assertActorRow
    , loadActor
    , loadRoleGrantSet
    , fetchList
    , fetchByKey
    , targetForNew
    , targetForSaved
    , fromAuthGrant
    , rolePatternGrants
    , parseScope
    , scopeToColumns
    , Subject (..)
    , keySubject
    , AuthRegistry (..)
    , libraryEntities
    , writePathRegistry
    , isAdminWriteAll
    , unixPermSideTable
    , unixFactsOfRow
    , rowGroupPerms
    ) where

import Control.Exception (throwIO)
import Control.Monad (filterM)
import Control.Monad.IO.Class (MonadIO, liftIO)
import Data.Int (Int64)
import Data.Map (Map)
import qualified Data.Map as M
import Data.Maybe (mapMaybe)
import Data.Proxy (Proxy (..))
import Data.Set (Set)
import qualified Data.Set as S
import Data.Text (Text)
import qualified Data.Text as T
import Data.Word (Word8)
import AuthError (AuthError (..))
import Database.Persist
    ( Entity (..)
    , Filter
    , Key
    , PersistEntity
    , SelectOpt
    , ToBackendKey
    , entityDef
    , get
    , getJust
    , selectList
    , toPersistValue
    , (==.)
    , (<-.)
    )
import Database.Persist.EntityDef.Internal (EntityDef (..))
import Database.Persist.Names (unEntityNameDB)
import Database.Persist.Sql
    ( Single (Single)
    , SqlBackend
    , SqlPersistT
    , fromSqlKey
    , rawSql
    , toSqlKey
    )
import qualified AuthModel
import qualified UnixPerm

-- | Entities whose access is governed by grants. 'permEntity' is the name
-- used in 'AuthModel.AuthGrant' rows and 'AuthModel.AuditEntry' rows.
-- The application using this library defines the instances for its own
-- entities (an instance can live next to the application's model).
class PersistEntity e => Protected e where
    permEntity :: Proxy e -> Text
    -- | The owning subject of a row, when it can be determined from the
    -- row alone (a row being inserted has no key yet, so a self-scope
    -- grant never authorizes creating the subject entity itself, only
    -- rows that reference one).
    rowOwner :: e -> Maybe Subject
    rowOwner _ = Nothing
    -- | The owning subject of an existing row. Defaults to 'rowOwner';
    -- a subject entity overrides it (a subject owns itself).
    keyOwner :: Key e -> e -> Maybe Subject
    keyOwner _ = rowOwner
    -- | The Unix facts of a participating row: the owner, the
    -- mode bytes and the group entries of the generated side table, the
    -- step-3 input of 'canUnix'. The default 'Nothing' marks a table that
    -- does not participate; a participating entity overrides this with
    -- 'unixFactsOfRow' (one line, next to its 'UnixPerm.UnixPermRow'
    -- instance). The row-access helpers consult it on every check.
    unixFactsOf :: MonadIO m => Proxy e -> Key e -> e -> SqlPersistT m (Maybe UnixPerm.UnixFacts)
    unixFactsOf _ _ _ = pure Nothing

-- | A polymorphic pointer to a row of some table: the entity name (as
-- in 'permEntity') and the SQL row key. The same shape
-- 'AuthModel.AuditEntry' uses for its target. It links a user to the
-- rows it owns ('AuthModel.UserSubject') and tags the target of a
-- permission check, so \"self\" scope works for any application entity
-- without this library knowing the entity types.
data Subject = Subject
    { subjectEntity :: Text
    , subjectKey :: Int64
    }
    deriving (Eq, Ord, Show)

-- | A 'Subject' from a typed key. The entity name must match the
-- 'permEntity' of the entity's 'Protected' instance.
keySubject :: ToBackendKey SqlBackend e => Text -> Key e -> Subject
keySubject entity k = Subject entity (fromSqlKey k)

instance Protected AuthModel.User where permEntity _ = "User"
instance Protected AuthModel.UserSubject where permEntity _ = "UserSubject"
instance Protected AuthModel.AuditEntry where permEntity _ = "AuditEntry"
instance Protected AuthModel.Role where permEntity _ = "Role"
instance Protected AuthModel.UserRole where permEntity _ = "UserRole"
instance Protected AuthModel.AuthGrant where permEntity _ = "AuthGrant"
instance Protected AuthModel.Group where permEntity _ = "Group"
instance Protected AuthModel.UserGroup where permEntity _ = "UserGroup"

-- | The entity names of the tables this library owns: grants and audit
-- rows may name them. An application's registry is these plus the
-- application's own entities.
libraryEntities :: [Text]
libraryEntities =
    [ "User"
    , "UserSubject"
    , "AuditEntry"
    , "Role"
    , "UserRole"
    , "AuthGrant"
    , "Group"
    , "UserGroup"
    ]

-- | The application's knowledge about its entities, threaded through
-- 'loadActor' into the 'Actor' (and supplied to 'Db.Roles.createGrant'
-- for the validation of new grants).
data AuthRegistry = AuthRegistry
    { registryKnownEntities :: [Text]
    -- ^ the entity names accepted in grant rows (the library's
    -- 'libraryEntities' plus the application's protected entities)
    , registrySelfCapableEntities :: [Text]
    -- ^ the entities on which a self-scope grant is meaningful (their
    -- 'Protected' instances define an owner). A self-scope grant on
    -- anything else is rejected at creation time.
    }

-- | The registry of the audited write path ('Db.Versioned.assertWrite'):
-- 'can', the only decision used there, never consults the registry (it
-- is needed by 'canSomeRow' and grant validation, which run with the
-- application-supplied registry).
writePathRegistry :: AuthRegistry
writePathRegistry = AuthRegistry libraryEntities []

-- | The granularity of a grant.
data Scope
    = TableScope -- ^ every row of the entity
    | RowScope Int64 -- ^ only the row with this SQL key
    | SelfScope -- ^ only the rows owned by the acting user
    deriving (Eq, Show)

-- | "table" \/ "row" \/ "self" plus the rowKey column.
scopeToColumns :: Scope -> (Text, Maybe Int64)
scopeToColumns TableScope = ("table", Nothing)
scopeToColumns (RowScope k) = ("row", Just k)
scopeToColumns SelfScope = ("self", Nothing)

parseScope :: Text -> Maybe Int64 -> Maybe Scope
parseScope "table" _ = Just TableScope
parseScope "row" (Just k) = Just (RowScope k)
parseScope "self" _ = Just SelfScope
parseScope _ _ = Nothing

data Action = ActRead | ActWrite deriving (Eq, Show)

-- | What is being accessed: the entity, the specific row (when known) and
-- | the row's owner (when known). Missing information fails closed.
data Target = Target
    { targetEntity :: Text
    , targetRow :: Maybe Int64
    , targetOwner :: Maybe Subject
    }

targetForNew :: Protected e => Proxy e -> e -> Target
targetForNew p row = Target (permEntity p) Nothing (rowOwner row)

targetForSaved
    :: (Protected e, ToBackendKey SqlBackend e) => Proxy e -> Key e -> e -> Target
targetForSaved p k row = Target (permEntity p) (Just (fromSqlKey k)) (keyOwner k row)

-- | One permission, in the in-memory form the evaluator works on.
data Grant = Grant
    { gEntity :: Text -- ^ entity name or "*"
    , gScope :: Scope
    , gRead :: Bool
    , gWrite :: Bool
    }
    deriving (Eq, Show)

-- | 'AuthModel.AuthGrant' row -> evaluator grant. Unparseable rows are ignored
-- (fail closed); they can only exist through raw SQL.
fromAuthGrant :: AuthModel.AuthGrant -> Maybe Grant
fromAuthGrant g = do
    scope <- parseScope (AuthModel.authGrantScope g) (AuthModel.authGrantRowKey g)
    pure Grant
        { gEntity = AuthModel.authGrantEntity g
        , gScope = scope
        , gRead = AuthModel.authGrantCanRead g
        , gWrite = AuthModel.authGrantCanWrite g
        }

-- | The common access patterns of a role, as implicit grants. The
-- write flags imply the read ones (canWrite implies canRead).
rolePatternGrants :: AuthModel.Role -> [Grant]
rolePatternGrants r = concat
    [ [ wildcardGrant TableScope True False | AuthModel.roleReadAll r ]
    , [ wildcardGrant TableScope True True | AuthModel.roleWriteAll r ]
    , [ wildcardGrant SelfScope True False | AuthModel.roleSelfRead r ]
    , [ wildcardGrant SelfScope True True | AuthModel.roleSelfWrite r ]
    ]
  where
    wildcardGrant scope rd wr = Grant{gEntity = "*", gScope = scope, gRead = rd, gWrite = wr}

-- | The acting user with its effective permission set, loaded once per
-- request / write.
data Actor = Actor
    { actorUserId :: Key AuthModel.User
    , actorDisplayName :: Text -- ^ shown in the nav bar, links to /account
    , actorSubjects :: Set Subject -- ^ the owning-subject links of the user
    , actorGroupIds :: Set (Key AuthModel.Group) -- ^ the Unix-permission groups of the user
    , actorRoles :: [AuthModel.Role]
    , actorGrants :: [Grant] -- ^ direct + role grants + role pattern grants
    , actorRegistry :: AuthRegistry -- ^ the application's entity registry
    }

-- | The verdict of the role\/Grant layer: does this actor's permission set
-- cover this action on this target? No match means denied (fail closed).
-- This is steps 1-2 of the precedence of ADR-0001 (the admin role flags
-- travel inside the grant set as wildcard pattern grants); the Unix model
-- of a participating row is consulted on top of it by 'canUnix'.
can :: Actor -> Action -> Target -> Bool
can actor act t =
    any (grantMatches (actorUserId actor) (actorSubjects actor) act t Nothing) (actorGrants actor)

-- | The whole access decision of a participating table (ADR-0001): the
-- grant verdict of 'can' is step 2, the assembled Unix facts of the row
-- are step 3, and a deny is final ('UnixPerm.decideAccess'). The share
-- and delete actions have no grant of their own: they need the write
-- powers of the role\/Grant layer. A non-participating target
-- (@mfacts == Nothing@) falls from step 2 straight to deny, so 'canUnix'
-- with no facts is 'can'.
canUnix :: Actor -> UnixPerm.PermAction -> Target -> Maybe UnixPerm.UnixFacts -> Bool
canUnix actor pact t mfacts = UnixPerm.decideAccess pact facts
  where
    grantAct = case pact of
        UnixPerm.PermRead -> ActRead
        _ -> ActWrite
    facts = UnixPerm.AccessFacts
        { UnixPerm.factActor = actorUserId actor
        , UnixPerm.factActorGroups = actorGroupIds actor
        , UnixPerm.factAdminReadAll = any AuthModel.roleReadAll (actorRoles actor)
        , UnixPerm.factAdminWriteAll = any AuthModel.roleWriteAll (actorRoles actor)
        , UnixPerm.factGrantAllows =
            any (grantMatches (actorUserId actor) (actorSubjects actor) grantAct t mfacts) (actorGrants actor)
        , UnixPerm.factUnix = mfacts
        }

grantMatches
    :: Key AuthModel.User
    -> Set Subject
    -> Action
    -> Target
    -> Maybe UnixPerm.UnixFacts
    -> Grant
    -> Bool
grantMatches uid subjects act t mfacts g =
    entityOK && actionOK && scopeOK
  where
    entityOK = gEntity g == "*" || gEntity g == targetEntity t
    actionOK = case act of
        ActWrite -> gWrite g
        ActRead -> gRead g || gWrite g
    scopeOK = case gScope g of
        TableScope -> True
        RowScope rk -> targetRow t == Just rk
        -- on a participating table the self scope resolves against the
        -- Unix owner as well: the owner of the row is the
        -- "own rows" of the user, with or without a UserSubject link
        SelfScope ->
            maybe False (`S.member` subjects) (targetOwner t)
                || maybe False ((== Just uid) . UnixPerm.unixOwner) mfacts

-- | Whether the actor holds a row-restricted (self or row scope) grant of
-- the needed strength that can actually match a row of the entity. The
-- Unix model never widens this pass-through: an actor whose only access
-- to a participating table comes from its modes (step 3) has no grant and
-- is not let through here - the routes of such tables must be reachable
-- for their owners and group members some other way (e.g. an
-- application-level route for the participating entity). The
-- route-level gate of the web application checks a table-level target,
-- which such grants can never match; this is the pass-through that lets
-- the request reach the row layer ('fetchList', 'fetchByKey',
-- 'assertActor'), where the actual rows are filtered. It grants nothing
-- by itself: every handler still goes through the row-level checks.
--
-- Fail-closed per entity: a row grant passes only its own entity, and a
-- self grant is meaningful only on the self-capable entities (a wildcard
-- self grant, e.g. from a role 'selfWrite' pattern flag, must not open
-- the routes of entities whose rows have no owner, like the user and
-- role administration pages).
canSomeRow :: Actor -> Action -> Text -> Bool
canSomeRow actor act entity = any matches (actorGrants actor)
  where
    matches g = actionOK g && case gScope g of
        -- table grants are the 'can' decision; the pass-through never widens them
        TableScope -> False
        -- a row grant of another entity can never match this entity's rows
        RowScope _ -> gEntity g == entity
        -- self scope needs rows an owner link makes meaningful
        SelfScope ->
            entity `elem` registrySelfCapableEntities (actorRegistry actor)
                && (gEntity g == entity || gEntity g == "*")
    actionOK g = case act of
        ActWrite -> gWrite g
        ActRead -> gRead g || gWrite g

-- | Fail with 'AuthError.ErrNotAuthorized' unless the actor may perform the action.
assertActor :: MonadIO m => Actor -> Action -> Target -> SqlPersistT m ()
assertActor actor act t = assertActorUnix actor act t Nothing

-- | 'assertActor' with the Unix facts of a participating row:
-- the full precedence of 'canUnix', fail-closed.
assertActorUnix
    :: MonadIO m => Actor -> Action -> Target -> Maybe UnixPerm.UnixFacts -> SqlPersistT m ()
assertActorUnix actor act t mfacts
    | canUnix actor (permActionOf act) t mfacts = pure ()
    | otherwise =
        liftIO . throwIO . ErrNotAuthorized $
            T.pack (show act)
                <> " on "
                <> targetEntity t
                <> " (row "
                <> maybe "?" (T.pack . show) (targetRow t)
                <> ") as user "
                <> T.pack (show (fromSqlKey (actorUserId actor)))

-- | The 'UnixPerm.PermAction' of a grant-layer action: read is read, the
-- write action covers the write, share and delete powers (a Grant has no
-- share or delete flag of its own; they need the write grant).
permActionOf :: Action -> UnixPerm.PermAction
permActionOf ActRead = UnixPerm.PermRead
permActionOf ActWrite = UnixPerm.PermWrite

-- | The write-side gate of a participating row: 'assertActorUnix' over the
-- row's own assembled facts ('unixFactsOf'), so the Unix model of the row
-- is step 3 of the check. A missing row has no Unix facts, so it is
-- judged by the grant layer alone; callers that need existence
-- semantics fetch the row first ('fetchByKey').
assertActorRow
    :: (Protected e, ToBackendKey SqlBackend e, MonadIO m)
    => Proxy e
    -> Actor
    -> Action
    -> Key e
    -> SqlPersistT m ()
assertActorRow p actor act k = do
    mrow <- get k
    case mrow of
        Just row -> do
            mfacts <- unixFactsOf p k row
            assertActorUnix actor act (targetForSaved p k row) mfacts
        Nothing ->
            assertActorUnix actor act (Target (permEntity p) (Just (fromSqlKey k)) Nothing) Nothing

-- | Load an actor with its full effective permission set. Unknown user
-- fails closed. The application passes its 'AuthRegistry' so the actor
-- can validate entity names and self-scope meaning.
loadActor :: MonadIO m => AuthRegistry -> Key AuthModel.User -> SqlPersistT m Actor
loadActor registry uid = do
    muser <- get uid
    case muser of
        Nothing ->
            liftIO . throwIO . ErrNotAuthorized $
                "unknown user " <> T.pack (show (fromSqlKey uid))
        Just u -> do
            subjectRows <- selectList [AuthModel.UserSubjectUserId ==. uid] []
            let subjects =
                    [ Subject (AuthModel.userSubjectSubjectEntity sv) (AuthModel.userSubjectSubjectKey sv)
                    | Entity _ sv <- subjectRows
                    ]
            groupRows <- selectList [AuthModel.UserGroupUserId ==. uid] []
            let groupIds = S.fromList (map (AuthModel.userGroupGroupId . entityVal) groupRows)
            memberships <- selectList [AuthModel.UserRoleUserId ==. uid] []
            let roleIds = map (AuthModel.userRoleRoleId . entityVal) memberships
            roles <- mapM getJust roleIds
            roleGrantRows <- selectList [AuthModel.AuthGrantRoleId <-. map Just roleIds] []
            directGrantRows <- selectList [AuthModel.AuthGrantUserId ==. Just uid] []
            pure Actor
                { actorUserId = uid
                , actorDisplayName = AuthModel.userDisplayName u
                , actorSubjects = S.fromList subjects
                , actorGroupIds = groupIds
                , actorRoles = roles
                , actorRegistry = registry
                , actorGrants =
                    mapMaybe (fromAuthGrant . entityVal) (roleGrantRows ++ directGrantRows)
                        ++ concatMap rolePatternGrants roles
                }

-- | Whether the acting user holds the writeAll admin role flag, the
-- admin branch of the chmod\/chown\/chgrp rights (owner always, plus
-- admins). Unknown users fail closed; 'Nothing' is the CLI bootstrap
-- path and passes, like every write chokepoint of this library.
isAdminWriteAll :: MonadIO m => Maybe (Key AuthModel.User) -> SqlPersistT m Bool
isAdminWriteAll Nothing = pure True
isAdminWriteAll (Just uid) = do
    actor <- loadActor writePathRegistry uid
    pure (any AuthModel.roleWriteAll (actorRoles actor))

-- | The role-side twin of 'loadActor': the record and the evaluator
-- grants of the given roles, as (key, (role, row grants)) tuples. Only
-- the 'AuthGrant' rows are materialized here; the pattern flags are
-- added by the caller ('rolePatternGrants' - see
-- 'Web.CrudPermissions.canAssignRole', the anti-escalation check of the
-- role assignment, which compares a role's full effective grant set
-- against the acting user's). Unknown roles are absent from the
-- result: callers must fail closed on them. Like 'loadActor', this
-- reads the rows directly, not through the row-authorization filter -
-- it is the authorization layer itself.
loadRoleGrantSet
    :: MonadIO m
    => [Key AuthModel.Role]
    -> SqlPersistT m [(Key AuthModel.Role, (AuthModel.Role, [Grant]))]
loadRoleGrantSet rids = do
    roleEnts <- selectList [AuthModel.RoleId <-. rids] []
    grantRows <- selectList [AuthModel.AuthGrantRoleId <-. map Just rids] []
    pure
        [ ( rk
          , ( r
            , mapMaybe (fromAuthGrant . entityVal)
                [ g
                | g <- grantRows
                , AuthModel.authGrantRoleId (entityVal g) == Just rk
                ]
            )
          )
        | Entity rk r <- roleEnts
        ]

-- | 'selectList' that returns only the rows the actor may read: the grant
-- layer ('can') short-circuits on a table-scope read grant; otherwise
-- every fetched row is checked through the whole precedence ('canUnix',
-- with the row's Unix facts when the table participates). This data is
-- small; correctness first.
fetchList
    :: (Protected e, ToBackendKey SqlBackend e, MonadIO m)
    => Proxy e
    -> Actor
    -> [Filter e]
    -> [SelectOpt e]
    -> SqlPersistT m [Entity e]
fetchList p actor filters opts
    | any tableReadGrant (actorGrants actor) = selectList filters opts
    | otherwise = do
        ents <- selectList filters opts
        filterM visible ents
  where
    tableReadGrant g =
        gEntity g == permEntity p && gScope g == TableScope && (gRead g || gWrite g)
    visible (Entity k row) = do
        mfacts <- unixFactsOf p k row
        pure (canUnix actor UnixPerm.PermRead (targetForSaved p k row) mfacts)

-- | 'get' + read check: a row the actor may not read is indistinguishable
-- from a row that does not exist. The check is the whole precedence
-- ('canUnix'), with the row's Unix facts when the table participates.
fetchByKey
    :: (Protected e, ToBackendKey SqlBackend e, MonadIO m)
    => Proxy e
    -> Actor
    -> Key e
    -> SqlPersistT m (Maybe (Entity e))
fetchByKey p actor k = do
    mrow <- get k
    case mrow of
        Just row -> do
            mfacts <- unixFactsOf p k row
            pure $
                if canUnix actor UnixPerm.PermRead (targetForSaved p k row) mfacts
                    then Just (Entity k row)
                    else Nothing
        Nothing -> pure Nothing

-- ------------------------------------------------------- Unix facts assembly

-- | The name of the generated @<Entity>GroupPerm@ side table of a
-- participating entity ('ModelGen.withUnixPermTables'): the entity's own
-- SQL table name plus the suffix. The schema is uniform and validated at
-- splice time (ref_row_id, group_id, mode), which is what the generic
-- queries below rely on.
unixPermSideTable :: PersistEntity e => Proxy e -> Text
unixPermSideTable p = unEntityNameDB (entityDB (entityDef p)) <> "_group_perm"

-- | The group entries of a participating row, read from its generated
-- side table. Must only be called on a participating entity (the side
-- table of a non-participating one does not exist).
rowGroupPerms
    :: (ToBackendKey SqlBackend e, MonadIO m)
    => Proxy e
    -> Key e
    -> SqlPersistT m (Map (Key AuthModel.Group) Word8)
rowGroupPerms p k = do
    rows <- rawSql
        ("SELECT \"group_id\", \"mode\" FROM \""
            <> unixPermSideTable p
            <> "\" WHERE \"ref_row_id\" = ?")
        [toPersistValue (fromSqlKey k)]
    pure . M.fromList $
        [(toSqlKey g, m) | (Single g, Single m) <- rows]

-- | The ready-made 'unixFactsOf' of a participating entity (ADR-0002): the
-- owner and the mode bytes come from its 'UnixPerm.UnixPermRow' instance,
-- the group entries from its generated side table:
--
-- > instance Protected MyEntity where
-- >     permEntity _ = "MyEntity"
-- >     unixFactsOf _ = DbAuth.unixFactsOfRow
unixFactsOfRow
    :: forall e m
     . (UnixPerm.UnixPermRow e, ToBackendKey SqlBackend e, MonadIO m)
    => Key e
    -> e
    -> SqlPersistT m (Maybe UnixPerm.UnixFacts)
unixFactsOfRow k row = do
    perms <- rowGroupPerms (Proxy :: Proxy e) k
    pure . Just $ UnixPerm.UnixFacts
        { UnixPerm.unixOwner = UnixPerm.permOwner row
        , UnixPerm.unixOwnerMode = UnixPerm.permOwnerMode row
        , UnixPerm.unixOthersMode = UnixPerm.permOthersMode row
        , UnixPerm.unixGroupPerms = perms
        }
