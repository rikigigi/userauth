{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
-- | The PUBLIC host-agnostic Admin CLI of the userauth library (ADR-0003):
-- user, role and group administration plus the interactive 'bootstrap'
-- (the first admin account) over an open connection. The entry knows
-- nothing of any host schema: it touches only the userauth-owned tables.
--
-- The host opens the connection and prints the returned lines; this
-- module NEVER runs migrations (ADR-0003: the application's @-web@
-- executable owns the schema) - on a database without the userauth
-- schema every subcommand fails with 'CliSchemaMissing'.
--
-- 'userauthCli' takes the interactive environment (prompts, password
-- source, confirmations) and the subcommand line, and returns the
-- human-readable output lines. Hosts that already hold a parsed
-- 'CliCommand' (a typed flag of their own command line, like a host
-- executable's @--create-user@) call 'userauthCliCommand' directly instead of
-- re-serializing it into a subcommand line.
--
-- The subcommands:
--
--   * @bootstrap [--display-name=X] [--no-totp] [--write-secret=F]@ -
--     interactively ask the username and the password of the first admin
--     account and create it with the @admin@ role. Idempotent seed: the
--     system user and the base roles are ensured first; an existing
--     admin only produces a warning. The password is chosen right here,
--     so @mustChangePassword@ stays false.
--   * @user create IDENT [--display-name=X] [--role=NAME]... [--no-totp]
--     [--no-must-change] [--write-secret=F]@ - create a login user
--     (password from the password source; @mustChangePassword@ true
--     unless @--no-must-change@).
--   * @user list@ / @user show IDENT@ - the accounts with their roles,
--     subjects, TOTP status, must-change and login state.
--   * @user delete IDENT [--yes]@ - delete (confirmation unless @--yes@).
--   * @user password IDENT@ - admin reset (re-arms must-change).
--   * @user totp enroll IDENT [--write-secret=F]@ - re-generate the
--     active TOTP secret and show its QR code.
--   * @user totp exempt IDENT@ / @user totp require IDENT@ - the
--     command-line-only switch of the TOTP requirement (never the web).
--   * @role list@ / @role create NAME [--description=X] [--read-all]
--     [--write-all] [--self-read] [--self-write]@ / @role assign IDENT
--     ROLE@ / @role unassign IDENT ROLE@.
--   * @group list@ / @group create NAME@ / @group delete NAME [--yes]@
--     / @group add IDENT GROUP@ / @group remove IDENT GROUP@.
--
-- Every mutation goes through the library's audited write functions with
-- the no-actor CLI context and a fixed human-readable note naming the
-- operation; credential material is never part of an audit entry and is
-- never printed except as the QR code / otpauth URI of a fresh secret
-- (optionally written to a 0600 file with @--write-secret@).
--
-- Facade of the split command layer: the pure parser,
-- types and output-line renderers live in "Userauth.Cli.Command", the
-- per-domain effect modules in "Userauth.Cli.Bootstrap", ".User",
-- ".Role" and ".Group"; this module keeps the interactive environment
-- ('CliEnv', 'defaultCliEnv'), the schema guard and the two entry points
-- and re-exports the public API unchanged.
module Userauth.Cli
    ( CliEnv (..)
    , defaultCliEnv
    , promptPassword
    , writeSecretFile
    , CliCommand (..)
    , CreateUserOpts (..)
    , BootstrapOpts (..)
    , RoleOpts (..)
    , CliError (..)
    , parseCli
    , describeCliError
    , schemaPresent
    , userauthCli
    , userauthCliCommand
    ) where

import Control.Monad (when)
import Control.Monad.IO.Class (MonadIO)
import Data.Char (toLower)
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.IO as TIO
import Database.Persist.Sql (Single (..), SqlPersistT, rawSql)
import System.Exit (exitFailure)
import System.IO
    ( hFlush
    , hIsTerminalDevice
    , hPutStrLn
    , hSetEcho
    , stderr
    , stdin
    , stdout
    )

import Userauth.Cli.Command
    ( BootstrapOpts (..)
    , CliCommand (..)
    , CliEnv (..)
    , CliError (..)
    , CreateUserOpts (..)
    , RoleOpts (..)
    , describeCliError
    , parseCli
    )

import Userauth.Cli.User (writeSecretFile)
import qualified Userauth.Cli.Bootstrap as Bootstrap
import qualified Userauth.Cli.Group as Group
import qualified Userauth.Cli.Role as Role
import qualified Userauth.Cli.User as User

-- | The standard environment: terminal-aware prompts on stdin/stdout.
defaultCliEnv :: IO CliEnv
defaultCliEnv = do
    tty <- hIsTerminalDevice stdin
    pure
        CliEnv
            { cliAskLine = \label -> do
                when tty $ do
                    putStr (T.unpack label)
                    hFlush stdout
                TIO.getLine
            , cliAskPassword = promptPassword
            , cliConfirm = \question -> do
                putStr (T.unpack question ++ " [y/N] ")
                hFlush stdout
                answer <- TIO.getLine
                pure (map toLower (T.unpack answer) `elem` ["y", "yes"])
            }

-- | Read the new password: on a terminal prompt twice with echo off and
-- check the repetition; when stdin is not a terminal (scripts, tests)
-- read a single line.
promptPassword :: IO Text
promptPassword = do
    tty <- hIsTerminalDevice stdin
    if not tty
        then TIO.getLine
        else do
            putStr "Password: "
            hFlush stdout
            hSetEcho stdin False
            p1 <- TIO.getLine
            putStrLn ""
            putStr "Repeat password: "
            hFlush stdout
            p2 <- TIO.getLine
            hSetEcho stdin True
            putStrLn ""
            if p1 == p2
                then pure p1
                else do
                    hPutStrLn stderr "Error: the passwords differ"
                    exitFailure

-- | Whether the open connection holds the userauth schema. The Admin CLI
-- never migrates (ADR-0003); every subcommand checks this first and
-- fails with 'CliSchemaMissing' on a foreign or not-yet-migrated file.
schemaPresent :: MonadIO m => SqlPersistT m Bool
schemaPresent = do
    rows <- rawSql "SELECT name FROM sqlite_master WHERE type='table' AND name='user'" []
    pure (not (null (rows :: [Single Text])))

-- | The library entry the hosts delegate to: parse the subcommand line
-- and run it over the open connection.
userauthCli
    :: MonadIO m
    => CliEnv
    -> [Text] -- ^ the subcommand with its options
    -> SqlPersistT m (Either CliError [Text])
userauthCli env args = case parseCli args of
    Left err -> pure (Left (CliArgError err))
    Right cmd -> userauthCliCommand env cmd

-- | Run one parsed subcommand over the open connection and return its
-- human-readable output lines.
userauthCliCommand
    :: MonadIO m
    => CliEnv
    -> CliCommand
    -> SqlPersistT m (Either CliError [Text])
userauthCliCommand env cmd = do
    ok <- schemaPresent
    if not ok
        then
            pure
                ( Left
                    ( CliSchemaMissing
                        "the database has no userauth schema: start the application's -web executable once first (it owns the migrations)"
                    )
                )
        else
            case cmd of
                CmdBootstrap opts -> Bootstrap.cmdBootstrap env opts
                CmdUserCreate opts -> User.cmdUserCreate env opts
                CmdUserList -> User.cmdUserList
                CmdUserShow ident -> User.cmdUserShow ident
                CmdUserDelete ident yesFlag -> User.cmdUserDelete env ident yesFlag
                CmdUserPassword ident -> User.cmdUserPassword env ident
                CmdUserTotpEnroll ident mfile -> User.cmdTotpEnroll ident mfile
                CmdUserTotpExempt ident -> User.cmdTotpExempt ident True
                CmdUserTotpRequire ident -> User.cmdTotpExempt ident False
                CmdRoleList -> Role.cmdRoleList
                CmdRoleCreate opts -> Role.cmdRoleCreate opts
                CmdRoleAssign u r -> Role.cmdRoleAssign u r True
                CmdRoleUnassign u r -> Role.cmdRoleAssign u r False
                CmdGroupList -> Group.cmdGroupList
                CmdGroupCreate name -> Group.cmdGroupCreate name
                CmdGroupDelete name yesFlag -> Group.cmdGroupDelete env name yesFlag
                CmdGroupAdd u g -> Group.cmdGroupMember u g True
                CmdGroupRemove u g -> Group.cmdGroupMember u g False
