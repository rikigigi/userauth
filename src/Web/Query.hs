{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE FlexibleContexts #-}
-- | An authorized query builder: every query is automatically filtered
-- by the actor's row-level permissions through 'DbAuth.fetchList'.
--
-- SECURITY: The 'build' function takes the actor from the Query and calls
-- 'DbAuth.fetchList' internally. There is no escape hatch to run an
-- unfiltered query. The actor's permissions are checked per-row.
--
-- This module separates the pure query construction (Query type, builder
-- functions) from the execution (build/buildOne), so the construction
-- can be unit-tested without a database.
module Web.Query
    ( -- * Query type
      Query
    , mkQuery

      -- * Query construction
    , selectAll
    , selectBy
    , withFilters
    , withOpts
    , searchText
    , dateRange
    , sortBy
    , sortDesc
    , limit

      -- * Execution (requires DB)
    , build
    , buildOne
    , buildCount

      -- * Accessors (for testing)
    , queryActor
    , queryFilters
    , queryOpts
    ) where

import Control.Monad.IO.Class (MonadIO)
import Data.Maybe (catMaybes)
import Data.Proxy (Proxy (..))
import Data.Text (Text)
import qualified Data.Text as T
import Data.Time.Clock (UTCTime)
import Database.Persist
    ( Entity (..)
    , EntityField
    , Filter
    , Key
    , SelectOpt (..)
    , ToBackendKey
    , (>=.)
    , (<.)
    )
import Database.Persist.Sql (SqlBackend, SqlPersistT)

import qualified DbAuth
import Web.Context (RequestContext (..))

-- | A query under construction. The entity type is fixed at creation
-- ('selectAll'/'selectBy') and filters accumulate.
--
-- SECURITY: The 'qActor' field is set at creation from the
-- RequestContext and is used by 'build' to call 'DbAuth.fetchList'.
-- Handlers cannot modify it after construction.
data Query e = Query
    { qProxy :: Proxy e
    , qActor :: DbAuth.Actor     -- ^ SECURITY: from RequestContext, immutable
    , qFilters :: [Filter e]
    , qOpts :: [SelectOpt e]
    , qPostFilter :: [Entity e] -> [Entity e]
      -- ^ Post-fetch filter (e.g. text search in Haskell)
    }

-- | Create a query from its components (for testing).
mkQuery
    :: Proxy e
    -> DbAuth.Actor
    -> [Filter e]
    -> [SelectOpt e]
    -> Query e
mkQuery p actor filters opts = Query
    { qProxy = p
    , qActor = actor
    , qFilters = filters
    , qOpts = opts
    , qPostFilter = id
    }

-- | Access the actor (for testing).
queryActor :: Query e -> DbAuth.Actor
queryActor = qActor

-- | Access the filters (for testing).
queryFilters :: Query e -> [Filter e]
queryFilters = qFilters

-- | Access the options (for testing).
queryOpts :: Query e -> [SelectOpt e]
queryOpts = qOpts

-- | Start a query for all rows of an entity.
--
-- The actor is taken from the RequestContext - it is not a parameter
-- to the resulting Query modification functions, so handlers cannot
-- accidentally use the wrong actor.
selectAll
    :: RequestContext
    -> Proxy e
    -> Query e
selectAll ctx p = Query
    { qProxy = p
    , qActor = ctxActor ctx
    , qFilters = []
    , qOpts = []
    , qPostFilter = id
    }

-- | Add equality filters.
selectBy
    :: [Filter e]
    -> Query e
    -> Query e
selectBy fs q = q { qFilters = qFilters q ++ fs }

-- | Replace all filters (for testing/custom queries).
withFilters
    :: [Filter e]
    -> Query e
    -> Query e
withFilters fs q = q { qFilters = fs }

-- | Replace all options (for testing/custom queries).
withOpts
    :: [SelectOpt e]
    -> Query e
    -> Query e
withOpts opts q = q { qOpts = opts }

-- | Add a post-fetch text search filter (case-insensitive substring).
-- The actual filtering happens in Haskell after fetch, but the fetch
-- is still authorized.
searchText
    :: (e -> Text)           -- ^ field extractor
    -> Maybe Text            -- ^ search term from query param
    -> Query e
    -> Query e
searchText _ Nothing q = q
searchText _ (Just "") q = q
searchText field (Just needle) q =
    let needle' = T.toLower (T.filter (/= ' ') needle)
        matches ent =
            let hay = T.toLower (T.filter (/= ' ') (field (entityVal ent)))
            in needle' `T.isInfixOf` hay
    in q { qPostFilter = qPostFilter q . filter matches }

-- | Add a date range filter on a UTCTime field.
-- This is a type-indexed helper: the caller provides the field selector.
dateRange
    :: (EntityField e UTCTime)  -- ^ the date field
    -> Maybe UTCTime            -- ^ from (inclusive)
    -> Maybe UTCTime            -- ^ to (exclusive)
    -> Query e
    -> Query e
dateRange _ Nothing Nothing q = q
dateRange field mfrom mto q = q
    { qFilters = qFilters q ++ catMaybes
        [ (field >=.) <$> mfrom
        , (field <.) <$> mto
        ]
    }

-- | Add ascending sort.
sortBy
    :: EntityField e v
    -> Query e
    -> Query e
sortBy field q = q { qOpts = qOpts q ++ [Asc field] }

-- | Add descending sort.
sortDesc
    :: EntityField e v
    -> Query e
    -> Query e
sortDesc field q = q { qOpts = qOpts q ++ [Desc field] }

-- | Limit results.
limit :: Int -> Query e -> Query e
limit n q = q { qOpts = qOpts q ++ [LimitTo n] }

-- | Execute the query with authorization.
--
-- SECURITY: This calls 'DbAuth.fetchList' which:
--   1. Checks if actor has table-level read grant → returns all rows
--   2. Otherwise, fetches all rows and filters by row-level grants
--   3. Self-scope users only see their own rows
--   4. Row-scope users only see the specific rows
--
-- Then applies the post-fetch filter (e.g. text search).
--
-- There is NO way to bypass this filtering.
build
    :: (DbAuth.Protected e, ToBackendKey SqlBackend e, MonadIO m)
    => Query e
    -> SqlPersistT m [Entity e]
build q = do
    ents <- DbAuth.fetchList (qProxy q) (qActor q) (qFilters q) (qOpts q)
    pure (qPostFilter q ents)

-- | Execute and get the first result (for detail pages).
--
-- SECURITY: Uses 'DbAuth.fetchByKey' which returns 'Nothing' for
-- unauthorized rows (indistinguishable from non-existent rows).
buildOne
    :: (DbAuth.Protected e, ToBackendKey SqlBackend e, MonadIO m)
    => Query e
    -> Key e
    -> SqlPersistT m (Maybe (Entity e))
buildOne q k = DbAuth.fetchByKey (qProxy q) (qActor q) k

-- | Count authorized rows (for pagination).
buildCount
    :: (DbAuth.Protected e, ToBackendKey SqlBackend e, MonadIO m)
    => Query e
    -> SqlPersistT m Int
buildCount q = do
    ents <- DbAuth.fetchList (qProxy q) (qActor q) (qFilters q) []
    pure (length (qPostFilter q ents))
