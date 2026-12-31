-- | The Unix permission model: the row-side contract
-- ('UnixPermRow') plus the PURE access decision the whole authorization
-- stack resolves through (ADR-0001). The database layer assembles the
-- facts of one check ('UnixFacts', 'AccessFacts') and calls 'decideAccess';
-- nothing in this module touches the database, so every precedence rule is
-- unit- and property-tested without one.
--
-- A participating table carries the columns @ownerUserId UserId Maybe@
-- (absent for ownerless tables), @ownerMode Word8@ and @othersMode Word8@
-- (both derived by 'ModelGen.withUnixPermTables' validation at splice
-- time), plus a generated @<Entity>GroupPerm@ side table holding one mode
-- byte per (row, group). The mode byte: read = 4, write = 2, share = 1
-- (the \"x\" bit of the glossary, stored like the Unix execute bit), upper
-- nibble reserved. Deleting a row has no bit of its own: it requires the
-- write bit.
module UnixPerm
    ( UnixPermRow (..)
    , PermAction (..)
    , actionBit
    , maxMode
    , modeAllows
    , UnixFacts (..)
    , AccessFacts (..)
    , modeFor
    , decideAccess
    ) where

import Data.Bits ((.&.), (.|.))
import Data.Map (Map)
import qualified Data.Map as M
import Data.Set (Set)
import qualified Data.Set as S
import Data.Word (Word8)
import AuthModel (GroupId, UserId)

-- | The row-side contract: rows of a participating table plug into the
-- access decision through one 'UnixPermRow' instance per entity, written
-- next to the entity's other typeclass instances.
--
-- The instances are mechanical accessor redirections; @permOwner@ returning
-- 'Nothing' marks an ownerless table, for which the owner access step of
-- the decision function is skipped (and the instance is written without
-- an owner column to read from at all).
class UnixPermRow row where
    -- | The owner of the row, when the table has an owner column.
    permOwner :: row -> Maybe UserId
    -- | The mode byte applied to the owner ('permOwner' == acting user).
    permOwnerMode :: row -> Word8
    -- | The mode byte applied to everybody else (no owner and no group
    -- match).
    permOthersMode :: row -> Word8

-- | The actions the Unix permission model can gate.
data PermAction
    = PermRead
    | PermWrite
    | PermShare
    -- ^ the share bit of the glossary: creating a Share of a row
    | PermDelete
    -- ^ no bit of its own: deleting a row requires the write bit
    deriving (Eq, Show, Enum, Bounded)

-- | The mode bit of one action: read = 4, write = 2, share = 1, delete = write.
actionBit :: PermAction -> Word8
actionBit PermRead = 4
actionBit PermWrite = 2
actionBit PermShare = 1
actionBit PermDelete = 2

-- | The largest meaningful mode byte: the low nibble only, the upper
-- nibble is reserved.
maxMode :: Word8
maxMode = 7

-- | Whether a mode byte grants an action. Only the low nibble is
-- consulted (the upper nibble is reserved).
modeAllows :: PermAction -> Word8 -> Bool
modeAllows act mode = mode .&. actionBit act /= 0

-- | The Unix facts of one row of a participating table, assembled by the
-- database layer: the owner (absent on ownerless tables), the owner and
-- others mode bytes of the row, and the group entries of its generated
-- side table.
data UnixFacts = UnixFacts
    { unixOwner :: Maybe UserId
    , unixOwnerMode :: Word8
    , unixOthersMode :: Word8
    , unixGroupPerms :: Map GroupId Word8
    }
    deriving (Eq, Show)

-- | Which mode byte applies to the acting user on this row: the owner
-- mode when the user owns the row (ownerless rows have no owner, so no
-- user is ever the owner and the step is skipped), otherwise the UNION
-- (bitwise OR) of the entries of the user's groups - a group of the user
-- without an entry on the row contributes nothing - otherwise the others
-- mode.
modeFor :: UserId -> Set GroupId -> UnixFacts -> Word8
modeFor uid groups f
    | unixOwner f == Just uid = unixOwnerMode f
    | otherwise = case M.elems matching of
        [] -> unixOthersMode f
        (m : ms) -> foldl (.|.) m ms
  where
    matching = M.filterWithKey (\g _ -> g `S.member` groups) (unixGroupPerms f)

-- | The assembled facts of one access check. Steps 1 and 2 are the
-- role\/Grant layer's own verdicts, handed in as booleans; step 3 is the
-- Unix model of the row. 'factUnix' is 'Nothing' on tables that do not
-- participate.
data AccessFacts = AccessFacts
    { factActor :: UserId
    -- ^ the acting user
    , factActorGroups :: Set GroupId
    -- ^ the groups of the acting user (the group side of step 3)
    , factAdminReadAll :: Bool
    -- ^ the user holds the readAll admin role flag
    , factAdminWriteAll :: Bool
    -- ^ the user holds the writeAll admin role flag
    , factGrantAllows :: Bool
    -- ^ the verdict of the role\/Grant layer: a matching Grant covers this
    -- action on this target
    , factUnix :: Maybe UnixFacts
    -- ^ the Unix facts of the row; 'Nothing' = the table does not
    -- participate
    }
    deriving (Eq, Show)

-- | The whole authorization precedence (ADR-0001):
--
-- 1. the admin role flags (writeAll implies the read powers, exactly like
--    the role pattern grants of 'DbAuth.rolePatternGrants'),
-- 2. a matching Grant,
-- 3. the Unix model of a participating row,
-- 4. deny.
--
-- A Grant overrides a Unix mode; a Unix mode can never take access away
-- from a holder of a Grant. A non-participating table falls from step 2
-- straight to deny.
decideAccess :: PermAction -> AccessFacts -> Bool
decideAccess act f
    | adminStep = True
    | factGrantAllows f = True
    | otherwise = unixStep
  where
    adminStep = case act of
        PermRead -> factAdminReadAll f || factAdminWriteAll f
        _ -> factAdminWriteAll f
    unixStep =
        maybe False (modeAllows act . modeFor (factActor f) (factActorGroups f)) (factUnix f)
