{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
-- | The Admin CLI of \"Userauth.Cli\": the subcommand parser and the
-- command entry 'userauthCli', driven over a fresh in-memory sqlite
-- database (migrated with 'AuthModel.migrateAll', the same migration the
-- applications' -web executables run). Every mutating subcommand is
-- also checked for its audit entry (the CLI writes with the no-actor
-- context and a fixed note naming the operation).
module CliSpec (spec) where

import Control.Monad (forM_)
import Control.Monad.IO.Class (MonadIO)
import Data.Maybe (isJust)
import Data.Text (Text)
import qualified Data.Text as T
import Database.Persist
    ( Entity (..)
    , SelectOpt (Asc)
    , selectList
    )
import Database.Persist.Sql (SqlPersistT)
import Database.Persist.Sqlite (runMigration, runSqlite)
import Test.Hspec

import qualified Auth
import qualified AuthModel
import Userauth.Cli

-- | A pure CLI environment: fixed username answer, fixed password,
-- fixed confirmation answer.
testEnv :: Text -> Text -> Bool -> CliEnv
testEnv ident pw confirm =
    CliEnv
        { cliAskLine = \_ -> pure ident
        , cliAskPassword = pure pw
        , cliConfirm = \_ -> pure confirm
        }

rootEnv :: CliEnv
rootEnv = testEnv "root" "pw-12345" True

-- | Run one subcommand line over a fresh migrated in-memory database.
runCli :: CliEnv -> [Text] -> IO (Either CliError [Text])
runCli env args =
    runSqlite ":memory:" $ do
        runMigration AuthModel.migrateAll
        userauthCli env args

-- | Run a sequence of (environment, subcommand line) pairs over ONE
-- fresh migrated in-memory database.
runSeq :: [(CliEnv, [Text])] -> IO [Either CliError [Text]]
runSeq cmds =
    runSqlite ":memory:" $ do
        runMigration AuthModel.migrateAll
        mapM (uncurry userauthCli) cmds

allUsers :: MonadIO m => SqlPersistT m [Entity AuthModel.User]
allUsers = selectList [] [Asc AuthModel.UserIdent]

allAudit :: MonadIO m => SqlPersistT m [Entity AuthModel.AuditEntry]
allAudit = selectList [] []

findUser :: Text -> [Entity AuthModel.User] -> Maybe (Entity AuthModel.User)
findUser ident us = case [e | e@(Entity _ u) <- us, AuthModel.userIdent u == ident] of
    (e : _) -> Just e
    [] -> Nothing

spec :: Spec
spec = do
    describe "parseCli" $ do
        it "parses bootstrap with its flags" $
            parseCli ["bootstrap", "--no-totp", "--write-secret=/tmp/s"]
                `shouldBe` Right (CmdBootstrap (BootstrapOpts Nothing True (Just "/tmp/s")))
        it "parses user create with repeated roles" $
            parseCli ["user", "create", "alice", "--role=admin", "--role=viewer", "--no-must-change"]
                `shouldBe` Right
                    ( CmdUserCreate
                        CreateUserOpts
                            { cuoIdent = "alice"
                            , cuoDisplayName = Nothing
                            , cuoSubjects = []
                            , cuoRoles = ["admin", "viewer"]
                            , cuoNoTotp = False
                            , cuoMustChange = False
                            , cuoWriteSecret = Nothing
                            }
                    )
        it "parses user delete --yes" $
            parseCli ["user", "delete", "alice", "--yes"]
                `shouldBe` Right (CmdUserDelete "alice" True)
        it "parses role create with flags" $
            parseCli ["role", "create", "viewer", "--read-all", "--description=Read only"]
                `shouldBe` Right
                    ( CmdRoleCreate
                        RoleOpts
                            { roName = "viewer"
                            , roDescription = Just "Read only"
                            , roReadAll = True
                            , roWriteAll = False
                            , roSelfRead = False
                            , roSelfWrite = False
                            }
                    )
        it "rejects an unknown subcommand" $
            case parseCli ["frobnicate"] of
                Left err -> err `shouldSatisfy` T.isInfixOf "unknown subcommand"
                Right _ -> expectationFailure "expected a parse error"
        it "rejects an unknown option" $
            case parseCli ["user", "list", "--bogus"] of
                Left err -> err `shouldSatisfy` T.isInfixOf "unknown option"
                Right _ -> expectationFailure "expected a parse error"
        it "rejects a missing positional" $
            case parseCli ["user", "show"] of
                Left err -> err `shouldSatisfy` T.isInfixOf "missing"
                Right _ -> expectationFailure "expected a parse error"

    describe "schema guard (ADR-0003: the CLI never migrates)" $ do
        it "fails clearly on a database without the userauth schema" $ do
            res <- runSqlite ":memory:" (userauthCli rootEnv ["user", "list"])
            case res of
                Left (CliSchemaMissing msg) -> msg `shouldSatisfy` T.isInfixOf "-web"
                other -> expectationFailure ("expected CliSchemaMissing, got " ++ show other)

    describe "bootstrap" $ do
        it "creates the first admin (interactive ident+password), seeded, must-change off, TOTP active, audited" $ do
            (res, users, memberships, audits) <- runSqlite ":memory:" $ do
                runMigration AuthModel.migrateAll
                r <- userauthCli rootEnv ["bootstrap"]
                us <- allUsers
                ms <- selectList [] []
                aus <- allAudit
                pure (r, us, ms :: [Entity AuthModel.UserRole], aus)
            case res of
                Left err -> expectationFailure ("bootstrap failed: " ++ show err)
                Right out -> do
                    out `shouldSatisfy` any (T.isInfixOf "created with the admin role")
                    out `shouldSatisfy` any (T.isInfixOf "otpauth URI:")
            -- the system user and the new admin exist
            let idents = map (AuthModel.userIdent . entityVal) users
            idents `shouldContain` ["root", "system"]
            case findUser "root" users of
                Nothing -> expectationFailure "the bootstrapped user 'root' is missing"
                Just (Entity rootKey root) -> do
                    AuthModel.userMustChangePassword root `shouldBe` False
                    AuthModel.userTotpExempt root `shouldBe` False
                    isJust (AuthModel.userTotpSecret root) `shouldBe` True
                    -- root holds the admin role
                    let adminKeys = [AuthModel.userRoleRoleId m | Entity _ m <- memberships, AuthModel.userRoleUserId m == rootKey]
                    length adminKeys `shouldBe` 1
            -- audited as a creation with the CLI note and no actor
            let creates = [e | e@(Entity _ a) <- audits, AuthModel.auditEntryEntity a == "User", AuthModel.auditEntryAction a == "create"]
            length creates `shouldBe` 1
            forM_ creates $ \e -> do
                AuthModel.auditEntryActorId (entityVal e) `shouldBe` Nothing
                maybe False (T.isInfixOf "bootstrap") (AuthModel.auditEntryNote (entityVal e)) `shouldBe` True
        it "warns when an admin already exists but still proceeds" $ do
            res <- runSeq [(rootEnv, ["bootstrap"]), (testEnv "root2" "pw-999" True, ["bootstrap"])]
            case res of
                [Right _, Right out] -> out `shouldSatisfy` any (T.isInfixOf "already exists")
                other -> expectationFailure ("expected two successful bootstraps, got " ++ show other)
        it "refuses an empty password" $ do
            res <- runCli (testEnv "root" "" True) ["bootstrap"]
            case res of
                Left (CliOpError msg) -> msg `shouldBe` "the password must not be empty"
                other -> expectationFailure ("expected CliOpError, got " ++ show other)
        it "refuses an empty ident" $ do
            res <- runCli (testEnv "  " "pw-12345" True) ["bootstrap"]
            case res of
                Left (CliOpError msg) -> msg `shouldBe` "the user ident must not be empty"
                other -> expectationFailure ("expected CliOpError, got " ++ show other)

    describe "user create / list / show" $ do
        it "creates a user with a role, lists and shows it" $ do
            res <- runSeq
                [ (rootEnv, ["bootstrap"])
                , (testEnv "" "pw-alice" True, ["user", "create", "alice", "--role=admin"])
                , (rootEnv, ["user", "list"])
                , (rootEnv, ["user", "show", "alice"])
                ]
            case res of
                [Right _, Right outCreate, Right listOut, Right showOut] -> do
                    outCreate `shouldSatisfy` any (T.isInfixOf "\"alice\" created")
                    let aliceLine = [l | l <- listOut, T.isInfixOf "alice" l]
                    length aliceLine `shouldBe` 1
                    forM_ aliceLine $ \l -> do
                        l `shouldSatisfy` T.isInfixOf "roles=admin"
                        l `shouldSatisfy` T.isInfixOf "must-change=yes"
                        l `shouldSatisfy` T.isInfixOf "totp=active"
                    showOut `shouldSatisfy` any (T.isInfixOf "ident:         alice")
                other -> expectationFailure ("unexpected results: " ++ show other)
        it "fails on an unknown role before creating anything" $ do
            (res, users) <- runSqlite ":memory:" $ do
                runMigration AuthModel.migrateAll
                _ <- userauthCli rootEnv ["bootstrap"]
                r <- userauthCli (testEnv "" "pw-x" True) ["user", "create", "bob", "--role=nope"]
                us <- allUsers
                pure (r, us)
            case res of
                Left (CliOpError msg) -> msg `shouldSatisfy` T.isInfixOf "no role named"
                other -> expectationFailure ("expected CliOpError, got " ++ show other)
            map (AuthModel.userIdent . entityVal) users `shouldBe` ["root", "system"]
        it "fails on a duplicate ident" $ do
            res <- runSeq
                [ (rootEnv, ["bootstrap"])
                , (testEnv "" "pw-x" True, ["user", "create", "root"])
                ]
            case res of
                [Right _, Left (CliOpError msg)] -> msg `shouldSatisfy` T.isInfixOf "already exists"
                other -> expectationFailure ("unexpected results: " ++ show other)
        it "show of an unknown user fails" $ do
            res <- runSeq [(rootEnv, ["bootstrap"]), (rootEnv, ["user", "show", "ghost"])]
            case res of
                [Right _, Left (CliOpError msg)] -> msg `shouldSatisfy` T.isInfixOf "no user with ident"
                other -> expectationFailure ("unexpected results: " ++ show other)

    describe "user password" $ do
        it "resets the password (verifiable) and re-arms must-change, audited" $ do
            (res, muser, audits) <- runSqlite ":memory:" $ do
                runMigration AuthModel.migrateAll
                _ <- userauthCli rootEnv ["bootstrap"]
                _ <- userauthCli (testEnv "" "pw-alice" True) ["user", "create", "alice", "--no-must-change", "--no-totp"]
                r <- userauthCli (testEnv "" "pw-new" True) ["user", "password", "alice"]
                mus <- allUsers
                aus <- allAudit
                pure (r, findUser "alice" mus, aus)
            case res of
                Left err -> expectationFailure ("password reset failed: " ++ show err)
                Right out -> out `shouldSatisfy` any (T.isInfixOf "reset")
            case muser of
                Nothing -> expectationFailure "user 'alice' not found after the password reset"
                Just (Entity _ u) -> do
                    AuthModel.userMustChangePassword u `shouldBe` True
                    case AuthModel.userPasswordHash u of
                        Nothing -> expectationFailure "no password hash stored"
                        Just h -> do
                            ok <- Auth.verifyPasswordText "pw-new" h
                            ok `shouldBe` True
            let resets = [a | Entity _ a <- audits, AuthModel.auditEntryAction a == "update"]
            length resets `shouldSatisfy` (>= 1)
        it "refuses an empty password" $ do
            res <- runSeq
                [ (rootEnv, ["bootstrap"])
                , (testEnv "" "" True, ["user", "password", "root"])
                ]
            case res of
                [Right _, Left (CliOpError msg)] -> msg `shouldBe` "the password must not be empty"
                other -> expectationFailure ("unexpected results: " ++ show other)

    describe "user delete" $ do
        it "deletes on confirmation and audits the deletion" $ do
            (res, users, audits) <- runSqlite ":memory:" $ do
                runMigration AuthModel.migrateAll
                _ <- userauthCli rootEnv ["bootstrap"]
                _ <- userauthCli (testEnv "" "pw-alice" True) ["user", "create", "alice", "--no-totp"]
                r <- userauthCli (testEnv "" "" True) ["user", "delete", "alice", "--yes"]
                us <- allUsers
                aus <- allAudit
                pure (r, us, aus)
            case res of
                Left err -> expectationFailure ("delete failed: " ++ show err)
                Right _ -> pure ()
            map (AuthModel.userIdent . entityVal) users `shouldBe` ["root", "system"]
            let deletes = [a | Entity _ a <- audits, AuthModel.auditEntryAction a == "delete"]
            length deletes `shouldBe` 1
        it "aborts without confirmation" $ do
            res <- runSeq
                [ (rootEnv, ["bootstrap"])
                , (testEnv "" "" False, ["user", "delete", "root"])
                ]
            case res of
                [Right _, Right out] -> out `shouldSatisfy` any (T.isInfixOf "aborted")
                other -> expectationFailure ("unexpected results: " ++ show other)
        it "never deletes the system user" $ do
            res <- runSeq [(rootEnv, ["bootstrap"]), (rootEnv, ["user", "delete", "system", "--yes"])]
            case res of
                [Right _, Left (CliOpError msg)] -> msg `shouldSatisfy` T.isInfixOf "system user"
                other -> expectationFailure ("unexpected results: " ++ show other)

    describe "user totp" $ do
        it "exempt clears the secrets, require re-arms, enroll re-generates" $ do
            (resExempt, u1, audits1) <- runSqlite ":memory:" $ do
                runMigration AuthModel.migrateAll
                _ <- userauthCli rootEnv ["bootstrap"]
                r <- userauthCli rootEnv ["user", "totp", "exempt", "root"]
                us <- allUsers
                aus <- allAudit
                pure (r, findUser "root" us, aus)
            case resExempt of
                Left err -> expectationFailure ("exempt failed: " ++ show err)
                Right _ -> pure ()
            case u1 of
                Nothing -> expectationFailure "user 'root' not found after totp exempt"
                Just (Entity _ u1') -> do
                    AuthModel.userTotpExempt u1' `shouldBe` True
                    AuthModel.userTotpSecret u1' `shouldBe` Nothing
            let waived = [a | Entity _ a <- audits1, maybe False (T.isInfixOf "waived") (AuthModel.auditEntryNote a)]
            length waived `shouldBe` 1

            (resEnroll, oldSecret, newSecret) <- runSqlite ":memory:" $ do
                runMigration AuthModel.migrateAll
                _ <- userauthCli rootEnv ["bootstrap"]
                us0 <- allUsers
                r <- userauthCli rootEnv ["user", "totp", "enroll", "root"]
                us1 <- allUsers
                pure
                    ( r
                    , AuthModel.userTotpSecret . entityVal <$> findUser "root" us0
                    , AuthModel.userTotpSecret . entityVal <$> findUser "root" us1
                    )
            case resEnroll of
                Left err -> expectationFailure ("enroll failed: " ++ show err)
                Right out -> do
                    out `shouldSatisfy` any (T.isInfixOf "re-generated")
                    out `shouldSatisfy` any (T.isInfixOf "Base32 secret:")
            case (oldSecret, newSecret) of
                (Just oldS, Just newS) -> do
                    isJust newS `shouldBe` True
                    (newS /= oldS) `shouldBe` True
                (Nothing, _) -> expectationFailure "user 'root' missing before totp enroll"
                (_, Nothing) -> expectationFailure "user 'root' missing after totp enroll"

            resRequire <- runSeq
                [ (rootEnv, ["bootstrap"])
                , (rootEnv, ["user", "totp", "exempt", "root"])
                , (rootEnv, ["user", "totp", "require", "root"])
                ]
            case resRequire of
                [Right _, Right _, Right out] -> out `shouldSatisfy` any (T.isInfixOf "/account")
                other -> expectationFailure ("unexpected results: " ++ show other)
        it "fails on an unknown user" $ do
            res <- runSeq [(rootEnv, ["bootstrap"]), (rootEnv, ["user", "totp", "exempt", "ghost"])]
            case res of
                [Right _, Left (CliOpError msg)] -> msg `shouldSatisfy` T.isInfixOf "no user with ident"
                other -> expectationFailure ("unexpected results: " ++ show other)

    describe "roles" $ do
        it "create / list / assign / unassign, with duplicate rejection" $ do
            res <- runSeq
                [ (rootEnv, ["bootstrap"])
                , (rootEnv, ["role", "create", "viewer", "--read-all", "--description=Read only"])
                , (rootEnv, ["role", "create", "viewer"])
                , (rootEnv, ["role", "list"])
                , (rootEnv, ["role", "assign", "root", "viewer"])
                , (rootEnv, ["user", "show", "root"])
                , (rootEnv, ["role", "unassign", "root", "viewer"])
                , (rootEnv, ["user", "show", "root"])
                , (rootEnv, ["role", "assign", "root", "ghost"])
                ]
            case res of
                [ Right _
                    , Right outCreate
                    , Left (CliOpError dup)
                    , Right listOut
                    , Right _
                    , Right showAssigned
                    , Right _
                    , Right showUnassigned
                    , Left (CliOpError noRole)
                    ] -> do
                    outCreate `shouldSatisfy` any (T.isInfixOf "\"viewer\" created")
                    dup `shouldSatisfy` T.isInfixOf "already exists"
                    listOut `shouldSatisfy` any (\l -> T.isInfixOf "viewer" l && T.isInfixOf "readAll=yes" l)
                    showAssigned `shouldSatisfy` any (T.isInfixOf "roles:         admin, viewer")
                    showUnassigned `shouldSatisfy` any (T.isInfixOf "roles:         admin")
                    noRole `shouldSatisfy` T.isInfixOf "no role named"
                other -> expectationFailure ("unexpected results: " ++ show other)

    describe "groups" $ do
        it "create / add / list / remove / delete, with duplicate rejection and abort" $ do
            res <- runSeq
                [ (rootEnv, ["bootstrap"])
                , (rootEnv, ["group", "create", "refs"])
                , (rootEnv, ["group", "create", "refs"])
                , (rootEnv, ["group", "add", "root", "refs"])
                , (rootEnv, ["group", "list"])
                , (rootEnv, ["group", "add", "ghost", "refs"])
                , (rootEnv, ["group", "remove", "root", "refs"])
                , (rootEnv, ["group", "list"])
                , (testEnv "" "" False, ["group", "delete", "refs"])
                , (rootEnv, ["group", "add", "root", "refs"])
                , (rootEnv, ["group", "delete", "refs", "--yes"])
                , (rootEnv, ["group", "list"])
                ]
            case res of
                [ Right _
                    , Right _
                    , Left (CliOpError dup)
                    , Right _
                    , Right listOut
                    , Left (CliOpError noUser)
                    , Right _
                    , Right listEmpty
                    , Right aborted
                    , Right _
                    , Right _
                    , Right finalList
                    ] -> do
                    dup `shouldSatisfy` T.isInfixOf "already exists"
                    listOut `shouldSatisfy` any (T.isInfixOf "refs: root")
                    noUser `shouldSatisfy` T.isInfixOf "no user with ident"
                    listEmpty `shouldSatisfy` any (T.isInfixOf "(no members)")
                    aborted `shouldSatisfy` any (T.isInfixOf "aborted")
                    finalList `shouldBe` []
                other -> expectationFailure ("unexpected results: " ++ show other)
        it "audits group writes" $ do
            audits <- runSqlite ":memory:" $ do
                runMigration AuthModel.migrateAll
                _ <- userauthCli rootEnv ["bootstrap"]
                _ <- userauthCli rootEnv ["group", "create", "refs"]
                _ <- userauthCli rootEnv ["group", "add", "root", "refs"]
                allAudit
            let entities = map (AuthModel.auditEntryEntity . entityVal) audits
            entities `shouldContain` ["Group", "UserGroup"]

    describe "audit trail of CLI writes" $ do
        it "records every user mutation with no actor and a CLI note" $ do
            audits <- runSqlite ":memory:" $ do
                runMigration AuthModel.migrateAll
                _ <- userauthCli rootEnv ["bootstrap"]
                _ <- userauthCli (testEnv "" "pw-alice" True) ["user", "create", "alice", "--no-totp"]
                _ <- userauthCli (testEnv "" "pw-new" True) ["user", "password", "alice"]
                _ <- userauthCli rootEnv ["user", "totp", "exempt", "alice"]
                _ <- userauthCli (testEnv "" "" True) ["user", "delete", "alice", "--yes"]
                allAudit
            -- every entry: no actor (the CLI marker; web writes always
            -- carry one) and a note naming the operation
            forM_ audits $ \(Entity _ a) -> do
                AuthModel.auditEntryActorId a `shouldBe` Nothing
                AuthModel.auditEntryNote a `shouldSatisfy` isJust
            let userActions = [AuthModel.auditEntryAction a | Entity _ a <- audits, AuthModel.auditEntryEntity a == "User"]
            userActions `shouldContain` ["create", "update", "delete"]
            -- the create entry carries the CLI note passed to createUser
            let notes = [n | Entity _ a <- audits, Just n <- [AuthModel.auditEntryNote a]]
            any (T.isInfixOf "userauth-exe") notes `shouldBe` True
