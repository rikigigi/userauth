{-# LANGUAGE QuasiQuotes #-}
{-# LANGUAGE TemplateHaskell #-}
-- | Dummy participating entities for the userauth test
-- suite: @DummyDoc@ carries the full Unix-permission column set,
-- @OwnerlessDoc@ opts out of the owner column (the column-less ownerless
-- case). The definitions live in their own module because GHC's stage
-- restriction requires the value passed to the 'ModelGen.withUnixPermTables'
-- splice of \"UnixPermDocs\" to be imported, not defined locally.
module UnixPermModels
    ( dummyDefs
    ) where

import Database.Persist.Quasi.Internal (UnboundEntityDef)
import Database.Persist.TH (persistLowerCase)

dummyDefs :: [UnboundEntityDef]
dummyDefs =
    [persistLowerCase|
DummyDoc
    ownerUserId UserId Maybe
    ownerMode   Word8
    othersMode  Word8
    name        Text
    deriving Show Eq

OwnerlessDoc
    ownerMode   Word8
    othersMode  Word8
    name        Text
    deriving Show Eq
|]
