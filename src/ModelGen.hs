{-# LANGUAGE OverloadedStrings #-}
-- | Helpers to derive extra entity definitions from the current-entity
-- definitions at Template Haskell time: the revision tables of the
-- "current + revision" pattern and the group-permission side tables of
-- the Unix permission model. Used by "Model" (and any
-- application model) inside the persistent splice.
--
-- This module exists separately from "Model" because GHC's stage
-- restriction requires functions used in a top-level splice to be
-- imported, not defined locally.
module ModelGen
    ( withRevisionTables
    , withUnixPermTables
    , managedFields
    ) where

import qualified Data.Char
import qualified Data.Map
import qualified Data.Text
import Data.List (find)
import Data.List.NonEmpty (NonEmpty ((:|)))
import Data.Text (Text)
import Database.Persist.EntityDef.Internal (EntityDef (..))
import Database.Persist.Names
    ( ConstraintNameDB (ConstraintNameDB)
    , ConstraintNameHS (ConstraintNameHS)
    , EntityNameDB (EntityNameDB)
    , EntityNameHS (EntityNameHS)
    , FieldNameDB (FieldNameDB)
    , FieldNameHS (FieldNameHS)
    , unEntityNameDB
    , unEntityNameHS
    )
import Database.Persist.Quasi.Internal
    ( UnboundEntityDef (..)
    , UnboundFieldDef (..)
    , isUnboundFieldNullable
    )
import Database.Persist.Types
    ( FieldCascade (FieldCascade)
    , FieldType (FTApp, FTTypeCon)
    , IsNullable (NotNullable)
    , UniqueDef (..)
    )

-- | Bookkeeping fields of the current rows that are replaced by the
-- revision row's own version/createdById/createdAt/note columns. A
-- versioned entity names its row-version counter @version@ - unless a
-- field of that name is impossible (FileObject's would clash with the
-- FileObjectVersion entity constructor), in which case it names it
-- @rowVersion@ and it is managed exactly the same way.
managedFields :: [FieldNameHS]
managedFields = map FieldNameHS ["version", "rowVersion", "createdAt", "updatedAt"]

isVersioned :: [Text] -> UnboundEntityDef -> Bool
isVersioned versioned ued =
    unEntityNameHS (entityHaskell (unboundEntityDef ued)) `elem` versioned

-- | All base entities plus one generated revision entity per versioned
-- entity. The application passes the names of its entities that follow
-- the current + revision pattern:
--
-- > $(persistFileWith lowerCaseSettings "config/models")
-- >   becomes
-- > withRevisionTables ["MyEntity", ...] $(persistFileWith ...)
--
-- The generated revision rows reference @UserId@ and @UTCTime@, so the
-- splice site must have this library's 'AuthModel.UserId' in scope.
withRevisionTables :: [Text] -> [UnboundEntityDef] -> [UnboundEntityDef]
withRevisionTables versioned defs =
    defs ++ map revisionOf (filter (isVersioned versioned) defs)

-- | Build the @<Entity>Revision@ definition from the @<Entity>@ one.
--
-- The snapshot columns are the current entity's columns minus the managed
-- ones; foreign keys keep working because binding follows the @XxxId@
-- type-name convention. The revision table has a unique constraint on
-- (parent, version).
revisionOf :: UnboundEntityDef -> UnboundEntityDef
revisionOf src =
    UnboundEntityDef
        { unboundForeignDefs = unboundForeignDefs src
        , unboundPrimarySpec = unboundPrimarySpec src
        , unboundEntityDef = revEntityDef
        , unboundEntityFields =
            parentField : versionField : (snapshotFields ++ metaFields)
        , unboundEntityDefSpan = Nothing
        }
  where
    srcED = unboundEntityDef src
    parentText = unEntityNameHS (entityHaskell srcED)
    parentDBText = unEntityNameDB (entityDB srcED)
    revText = parentText <> "Revision"
    revDBText = parentDBText <> "_revision"

    revEntityDef :: EntityDef
    revEntityDef = derivedEntityDef srcED revText revDBText [parentVersionUnique]

    parentFieldHS = FieldNameHS (lowerFirstText parentText <> "Id")
    parentFieldDB = FieldNameDB (parentDBText <> "_id")
    parentField = plainField parentFieldHS parentFieldDB (FTTypeCon Nothing (parentText <> "Id"))
    versionField = plainField (FieldNameHS "version") (FieldNameDB "version") (FTTypeCon Nothing "Int")
    metaFields =
        [ nullableField (FieldNameHS "createdById") (FieldNameDB "created_by_id")
            (FTTypeCon Nothing "UserId")
        , plainField (FieldNameHS "createdAt") (FieldNameDB "created_at") (FTTypeCon Nothing "UTCTime")
        , nullableField (FieldNameHS "note") (FieldNameDB "note") (FTTypeCon Nothing "Text")
        ]
    snapshotFields =
        [ f
        | f <- unboundEntityFields src
        , unboundFieldNameHS f `notElem` managedFields
        ]

    parentVersionUnique =
        UniqueDef
            { uniqueHaskell = ConstraintNameHS ("Unique" <> revText)
            , uniqueDBName = ConstraintNameDB ("uq_" <> revDBText <> "_parent_version")
            , uniqueFields =
                (parentFieldHS, parentFieldDB)
                    :| [ (FieldNameHS "version", FieldNameDB "version") ]
            , uniqueAttrs = []
            }

plainField :: FieldNameHS -> FieldNameDB -> FieldType -> UnboundFieldDef
plainField hs db ty =
    UnboundFieldDef
        { unboundFieldNameHS = hs
        , unboundFieldNameDB = db
        , unboundFieldAttrs = []
        , unboundFieldStrict = True
        , unboundFieldType = ty
        , unboundFieldCascade = FieldCascade Nothing Nothing
        , unboundFieldGenerated = Nothing
        , unboundFieldComments = Nothing
        }

-- | The 'EntityDef' scaffolding shared by every generated table: same id
-- kind as the source entity, no attributes\\/foreigns\\/derivings, the given
-- unique constraints. The actual columns live in the 'unboundEntityFields'
-- of the 'UnboundEntityDef' wrapped around it.
derivedEntityDef :: EntityDef -> Text -> Text -> [UniqueDef] -> EntityDef
derivedEntityDef srcED hsText dbText uniques =
    EntityDef
        { entityHaskell = EntityNameHS hsText
        , entityDB = EntityNameDB dbText
        , entityId = entityId srcED
        , entityAttrs = []
        , entityFields = []
        , entityUniques = uniques
        , entityForeigns = []
        , entityDerives = []
        , entityExtra = Data.Map.empty
        , entitySum = False
        , entityComments = Nothing
        , entitySpan = Nothing
        }

nullableField :: FieldNameHS -> FieldNameDB -> FieldType -> UnboundFieldDef
nullableField hs db ty =
    (plainField hs db ty)
        { unboundFieldType = FTApp (FTTypeCon Nothing "Maybe") ty
        }

-- | All base entities plus one generated @<Entity>GroupPerm@ side table
-- per participating entity of the Unix permission model
-- (ADR-0002), sibling of 'withRevisionTables':
--
-- > $(persistFileWith lowerCaseSettings "config/models")
-- >   becomes
-- > withUnixPermTables ["FileObject", ...] $(persistFileWith ...)
--
-- A participating entity carries the columns @ownerUserId UserId Maybe@
-- (optional: ownerless tables opt out of the owner access step),
-- @ownerMode Word8@ and @othersMode Word8@; anything else is rejected at
-- splice time. The generated side table is:
--
-- > <Entity>GroupPerm
-- >     refRowId <Entity>Id    -- typed FK, unique per (refRowId, groupId)
-- >     groupId  GroupId
-- >     mode     Word8
-- >     Unique<Entity>GroupPerm refRowId groupId
--
-- The splice site must have this library's 'AuthModel.UserId' and
-- 'AuthModel.GroupId' plus 'Data.Word.Word8' in scope (the Haskell types
-- of the generated columns). Compose with 'withRevisionTables' by
-- nesting, the revision generator outermost so it derives the revision
-- tables of the base entities, not of the side tables:
--
-- > withRevisionTables [...] (withUnixPermTables [...] $(persistFileWith ...))
withUnixPermTables :: [Text] -> [UnboundEntityDef] -> [UnboundEntityDef]
withUnixPermTables participating defs =
    defs ++ map groupPermOf participatingDefs
  where
    byName ued = unEntityNameHS (entityHaskell (unboundEntityDef ued))
    unknownNames =
        filter (`notElem` map byName defs) participating
    participatingDefs
        | not (null unknownNames) =
            error ("withUnixPermTables: no entity definition for " ++ show unknownNames)
        | otherwise =
            map checked (filter (\ued -> byName ued `elem` participating) defs)
    checked ued = case unixPermColumnProblems ued of
        [] -> ued
        problems ->
            error
                ( "withUnixPermTables: entity "
                    ++ Data.Text.unpack (byName ued)
                    ++ ": "
                    ++ Data.Text.unpack (Data.Text.intercalate ", " problems)
                )

-- | The columns a participating entity must (or may) carry: ownerMode and
-- othersMode are mandatory non-null Word8s, ownerUserId is an optional
-- nullable UserId. Everything else about the entity is left alone.
unixPermColumnProblems :: UnboundEntityDef -> [Text]
unixPermColumnProblems ued =
    required "ownerMode" isWord8Type
        ++ required "othersMode" isWord8Type
        ++ case field "ownerUserId" of
            Just f
                | not (isOwnerUserIdType (unboundFieldType f) && isNullable f) ->
                    ["ownerUserId must have type UserId Maybe"]
            _ -> []
  where
    field n =
        find ((== FieldNameHS n) . unboundFieldNameHS) (unboundEntityFields ued)
    isNullable f = isUnboundFieldNullable f /= NotNullable
    required n ok = case field n of
        Nothing -> [n <> " must have non-null type Word8"]
        Just f
            | not (ok (unboundFieldType f)) || isNullable f -> [n <> " must have non-null type Word8"]
        _ -> []

isWord8Type :: FieldType -> Bool
isWord8Type (FTTypeCon _ "Word8") = True
isWord8Type _ = False

-- | Both accepted spellings of @UserId Maybe@: the models-file form
-- (@ownerUserId UserId Maybe@ parses to the bare @UserId@ type plus a
-- nullability attribute) and the programmatic 'nullableField' form
-- (@Maybe@ applied to @UserId@).
isOwnerUserIdType :: FieldType -> Bool
isOwnerUserIdType (FTTypeCon _ "UserId") = True
isOwnerUserIdType (FTApp (FTTypeCon _ "Maybe") (FTTypeCon _ "UserId")) = True
isOwnerUserIdType _ = False

-- | Build the @<Entity>GroupPerm@ definition from the @<Entity>@ one: one
-- row per (row, group) holding the group's mode byte. The parent
-- reference is a typed foreign key backed by a real SQL constraint (the
-- parent entity is bound in the same splice). @groupId@ is a typed key
-- column with no SQL constraint: persistent only binds foreign keys
-- against entities of the same splice, and an explicit cross-splice
-- foreign key is a compile-time error, so like every cross-splice
-- @UserId@ column of the application models the referential integrity
-- lives in the library's write chokepoint ('Db.Groups'), not in SQL.
-- This is the sense of ADR-0002's \\"typed\\\" foreign key: a typed column
-- (not a polymorphic Int64), with the DB-level constraint where
-- persistent can express it.
groupPermOf :: UnboundEntityDef -> UnboundEntityDef
groupPermOf src =
    UnboundEntityDef
        { unboundForeignDefs = []
        , unboundPrimarySpec = unboundPrimarySpec src
        , unboundEntityDef = gpEntityDef
        , unboundEntityFields = [refRowField, groupField, modeField]
        , unboundEntityDefSpan = Nothing
        }
  where
    srcED = unboundEntityDef src
    parentText = unEntityNameHS (entityHaskell srcED)
    parentDBText = unEntityNameDB (entityDB srcED)
    gpText = parentText <> "GroupPerm"
    gpDBText = parentDBText <> "_group_perm"

    gpEntityDef :: EntityDef
    gpEntityDef = derivedEntityDef srcED gpText gpDBText [refGroupUnique]

    refRowField =
        plainField (FieldNameHS "refRowId") (FieldNameDB "ref_row_id") $
            FTTypeCon Nothing (parentText <> "Id")
    groupField =
        plainField (FieldNameHS "groupId") (FieldNameDB "group_id") $
            FTTypeCon Nothing "GroupId"
    modeField =
        plainField (FieldNameHS "mode") (FieldNameDB "mode") $
            FTTypeCon Nothing "Word8"

    refGroupUnique =
        UniqueDef
            { uniqueHaskell = ConstraintNameHS ("Unique" <> gpText)
            , uniqueDBName = ConstraintNameDB ("uq_" <> gpDBText <> "_ref_group")
            , uniqueFields =
                (FieldNameHS "refRowId", FieldNameDB "ref_row_id")
                    :| [(FieldNameHS "groupId", FieldNameDB "group_id")]
            , uniqueAttrs = []
            }

lowerFirstText :: Text -> Text
lowerFirstText t
    | Data.Text.null t = t
    | otherwise = case Data.Text.uncons t of
        Just (c, rest) -> Data.Text.cons (Data.Char.toLower c) rest
        Nothing -> t
