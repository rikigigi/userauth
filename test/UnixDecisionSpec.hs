{-# LANGUAGE OverloadedStrings #-}
-- The Arbitrary instances for the library types (PermAction, UnixFacts,
-- AccessFacts) below are orphan by necessity (QuickCheck's class, the
-- library's types); these orphans are intentional and local to the test
-- suite.
{-# OPTIONS_GHC -Wno-orphans #-}
-- | The pure access decision function of the Unix permission model
-- (ADR-0001): the precedence order (admin role flags, then a
-- matching Grant, then the Unix model of a participating row, then deny),
-- the union semantics of the group entries, the ownerless owner step and
-- the mode arithmetic (read = 4, write = 2, share = 1, delete requires
-- write, upper nibble reserved). Everything here is pure: the DB layer
-- assembles the facts ('UnixFacts', 'AccessFacts') and this is the single
-- decision both these tests and 'DbAuth' run.
module UnixDecisionSpec (spec) where

import Data.Bits ((.&.), (.|.))
import Data.Int (Int64)
import Data.Map (Map)
import qualified Data.Map as M
import qualified Data.Set as S
import Data.Word (Word8)
import Database.Persist.Sqlite (toSqlKey)
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck hiding ((.&.))

import qualified AuthModel
import UnixPerm

-- | Key generator input: keys only need equality and ordering here, so a
-- small non-negative integer wrapped with 'toSqlKey' is a fine stand-in.
newtype KeyGen = KeyGen Int
    deriving (Show)

instance Arbitrary KeyGen where
    arbitrary = KeyGen . getNonNegative <$> arbitrary
    shrink (KeyGen n) = KeyGen <$> shrink n

user :: KeyGen -> AuthModel.UserId
user = toSqlKey . keyOf

keyGen :: Gen KeyGen
keyGen = arbitrary

-- | Random group entries of one row: group keys are random stand-ins,
-- modes are arbitrary bytes.
permsGen :: Gen (Map AuthModel.GroupId Word8)
permsGen =
    M.fromList . fmap (\(g, m) -> (group g, m :: Word8))
        <$> listOf ((,) <$> keyGen <*> arbitrary)

group :: KeyGen -> AuthModel.GroupId
group = toSqlKey . keyOf

keyOf :: KeyGen -> Int64
keyOf (KeyGen n) = fromIntegral n

-- | The facts of one check, every layer denied by default.
noAccess :: AccessFacts
noAccess = AccessFacts
    { factActor = user (KeyGen 1)
    , factActorGroups = S.empty
    , factAdminReadAll = False
    , factAdminWriteAll = False
    , factGrantAllows = False
    , factUnix = Nothing
    }

-- | The Unix facts of one row, nobody allowed by default.
noPerms :: UnixFacts
noPerms = UnixFacts
    { unixOwner = Nothing
    , unixOwnerMode = 0
    , unixOthersMode = 0
    , unixGroupPerms = M.empty
    }

-- | A row whose owner mode applies to @u@; the group entries and the
-- others mode are irrelevant for the owner (the owner step ignores them).
ownFacts :: AuthModel.UserId -> Word8 -> UnixFacts
ownFacts u m = noPerms{unixOwner = Just u, unixOwnerMode = m}

-- | A row with group entries (and no owner, no others mode).
groupRow :: [(AuthModel.GroupId, Word8)] -> UnixFacts
groupRow entries = noPerms{unixGroupPerms = M.fromList entries}

spec :: Spec
spec = describe "the pure access decision (ADR-0001)" $ do
    describe "mode arithmetic" $ do
        it "read = 4, write = 2, share = 1" $ do
            modeAllows PermRead 4 `shouldBe` True
            modeAllows PermRead 2 `shouldBe` False
            modeAllows PermRead 1 `shouldBe` False
            modeAllows PermWrite 2 `shouldBe` True
            modeAllows PermWrite 4 `shouldBe` False
            modeAllows PermShare 1 `shouldBe` True
            modeAllows PermShare 6 `shouldBe` False
            modeAllows PermRead 6 `shouldBe` True
            modeAllows PermRead 0 `shouldBe` False

        it "delete requires the write bit, like write" $ do
            modeAllows PermDelete 2 `shouldBe` True
            modeAllows PermDelete 6 `shouldBe` True
            modeAllows PermDelete 4 `shouldBe` False
            modeAllows PermDelete 5 `shouldBe` False
            modeAllows PermDelete 1 `shouldBe` False

        prop "the upper nibble is reserved: only the low one is consulted" $
            \act m -> modeAllows act (m .&. 7) === modeAllows act (m :: Word8)

        prop "delete is allowed exactly when write is" $
            \m -> modeAllows PermDelete m === modeAllows PermWrite (m :: Word8)

    describe "which mode byte applies (owner / group union / others)" $ do
        it "the owner gets the owner mode; the group entries add nothing" $ do
            let u = user (KeyGen 1)
                g = group (KeyGen 7)
                gs = S.singleton g
                f = (groupRow [(g, 2)]){unixOwner = Just u, unixOwnerMode = 4}
            modeFor u gs f `shouldBe` 4

        it "a non-owner gets the union of its groups' entries" $ do
            let g1 = group (KeyGen 1)
                g2 = group (KeyGen 2)
                gs = S.fromList [g1, g2]
                f = groupRow [(g1, 4), (g2, 2)]
            modeFor (user (KeyGen 1)) gs f `shouldBe` 6

        it "the union is bitwise: two read-only groups do not give write" $ do
            let g1 = group (KeyGen 1)
                g2 = group (KeyGen 2)
                gs = S.fromList [g1, g2]
                f = groupRow [(g1, 4), (g2, 4)]
            modeFor (user (KeyGen 1)) gs f `shouldBe` 4

        it "a group of the user without an entry on the row contributes nothing" $ do
            let g1 = group (KeyGen 1)
                g2 = group (KeyGen 2)
                gs = S.fromList [g1, g2]
                f = groupRow [(g1, 4)]
            modeFor (user (KeyGen 1)) gs f `shouldBe` 4

        it "no matching entry falls back to the others mode" $ do
            let f = noPerms{unixOthersMode = 4}
            modeFor (user (KeyGen 1)) S.empty f `shouldBe` 4

        it "an ownerless row skips the owner step entirely" $ do
            let g = group (KeyGen 1)
                gs = S.singleton g
                f = (groupRow [(g, 2)]){unixOwnerMode = 6}
            modeFor (user (KeyGen 1)) gs f `shouldBe` 2
            modeFor (user (KeyGen 1)) S.empty f `shouldBe` 0

        prop "the owner step ignores every other fact" $
            forAll keyGen $ \k ->
                forAll arbitrary $ \ownerMode others ->
                    forAll permsGen $ \perms ->
                        let u = user k
                            gs = S.insert (group (KeyGen 0)) (M.keysSet perms)
                        in modeFor
                            u
                            gs
                            UnixFacts
                                { unixOwner = Just u
                                , unixOwnerMode = ownerMode
                                , unixOthersMode = others
                                , unixGroupPerms = perms
                                }
                            === ownerMode

        prop "a matching entry contributes exactly its bits to the union" $
            forAll keyGen $ \k ->
                forAll (listOf keyGen) $ \gsRaw ->
                    forAll permsGen $ \perms ->
                        let gs = S.fromList (fmap group gsRaw)
                            matching = M.elems (M.filterWithKey (\g _ -> g `S.member` gs) perms)
                        in not (null matching) ==>
                            modeFor (user k) gs (groupRow (M.toList perms))
                                === foldr1 (.|.) matching

        prop "without a matching entry the others mode applies" $
            forAll keyGen $ \k ->
                forAll (listOf keyGen) $ \gsRaw ->
                    forAll permsGen $ \perms ->
                        forAll arbitrary $ \others ->
                            let gs = S.fromList (fmap group gsRaw)
                                matching = M.filterWithKey (\g _ -> g `S.member` gs) perms
                            in M.null matching ==>
                                modeFor
                                    (user k)
                                    gs
                                    (groupRow (M.toList perms)){unixOthersMode = others}
                                    === others

    describe "the precedence order" $ do
        it "step 1: the admin role flags allow, whatever the Unix layer says" $ do
            let denied = Just noPerms
                f = noAccess{factUnix = denied}
            decideAccess PermRead f{factAdminReadAll = True} `shouldBe` True
            decideAccess PermWrite f{factAdminWriteAll = True} `shouldBe` True
            decideAccess PermDelete f{factAdminWriteAll = True} `shouldBe` True
            decideAccess PermShare f{factAdminWriteAll = True} `shouldBe` True

        it "step 1: readAll does not give the write powers" $ do
            let f = noAccess{factAdminReadAll = True, factUnix = Just noPerms}
            decideAccess PermRead f `shouldBe` True
            decideAccess PermWrite f `shouldBe` False
            decideAccess PermDelete f `shouldBe` False

        it "step 2: a matching Grant allows, whatever the Unix layer says" $ do
            let f = noAccess{factGrantAllows = True, factUnix = Just noPerms}
            decideAccess PermRead f `shouldBe` True
            decideAccess PermWrite f `shouldBe` True

        it "step 3: the Unix model allows when the earlier layers deny" $ do
            let f =
                    noAccess
                        { factUnix = Just (ownFacts (user (KeyGen 1)) 6)
                        }
            decideAccess PermRead f `shouldBe` True
            decideAccess PermWrite f `shouldBe` True
            decideAccess PermShare f `shouldBe` False

        it "step 4: everything denied means denied" $ do
            decideAccess PermRead noAccess `shouldBe` False
            decideAccess PermRead noAccess{factUnix = Just noPerms} `shouldBe` False

        it "a non-participating table never reaches the Unix step" $ do
            decideAccess
                PermWrite
                noAccess{factGrantAllows = False, factUnix = Nothing}
                `shouldBe` False

        prop "a Grant overrides the Unix model (Unix never overrides a Grant)" $
            forAll (elements [PermRead .. PermShare]) $ \act ->
                forAll arbitrary $ \(admin, unixFacts) ->
                    decideAccess
                        act
                        noAccess
                            { factGrantAllows = True
                            , factAdminReadAll = admin
                            , factAdminWriteAll = admin
                            , factUnix = unixFacts
                            }
                        === True

        prop "the writeAll admin flag overrides the Unix model" $
            forAll (elements [PermRead .. PermShare]) $ \act ->
                forAll arbitrary $ \unixFacts ->
                    decideAccess
                        act
                        noAccess{factAdminWriteAll = True, factUnix = unixFacts}
                        === True

        prop "the readAll admin flag overrides the Unix model for read" $
            forAll arbitrary $ \unixFacts ->
                decideAccess
                    PermRead
                    noAccess{factAdminReadAll = True, factUnix = unixFacts}
                    === True

        prop "with no admin and no Grant, the decision is exactly the Unix step" $
            forAll (elements [PermRead .. PermDelete]) $ \act ->
                forAll arbitrary $ \f ->
                    let f' =
                            f
                                { factAdminReadAll = False
                                , factAdminWriteAll = False
                                , factGrantAllows = False
                                }
                    in decideAccess act f'
                        === maybe
                            False
                            (modeAllows act . modeFor (factActor f') (factActorGroups f'))
                            (factUnix f')

-- ------------------------------------------------------------- generators

instance Arbitrary PermAction where
    arbitrary = elements [minBound .. maxBound]

instance Arbitrary UnixFacts where
    arbitrary = do
        hasOwner <- arbitrary
        k <- keyGen
        ownerMode <- arbitrary
        othersMode <- arbitrary
        perms <- permsGen
        pure UnixFacts
            { unixOwner = if hasOwner then Just (user k) else Nothing
            , unixOwnerMode = ownerMode
            , unixOthersMode = othersMode
            , unixGroupPerms = perms
            }

-- | The facts of one check with random keys and flags.
instance Arbitrary AccessFacts where
    arbitrary = AccessFacts
        <$> fmap user keyGen
        <*> fmap (S.fromList . fmap group) (listOf keyGen)
        <*> arbitrary
        <*> arbitrary
        <*> arbitrary
        <*> arbitrary
    shrink f =
        [f{factGrantAllows = False} | factGrantAllows f]
            ++ [f{factAdminReadAll = False} | factAdminReadAll f]
            ++ [f{factAdminWriteAll = False} | factAdminWriteAll f]
