{-# LANGUAGE OverloadedStrings #-}
-- | userauth-exe: the standalone Admin CLI of the userauth library
-- (ADR-0003): open a sqlite file and hand the subcommand line to
-- 'Userauth.Cli.userauthCli'.
--
-- Usage:
--
-- > userauth-exe --db=FILE bootstrap | user ... | role ... | group ...
--
-- The executable NEVER runs migrations (ADR-0003): the schema of a live
-- application database belongs to the application's @-web@ executable.
-- On a file without the userauth schema every subcommand fails with a
-- clear error. It works against the database of ANY application using
-- this library: it touches only the
-- userauth-owned tables.
module Main (main) where

import qualified Data.Text as T
import Database.Persist.Sqlite (runSqlite)
import System.Console.GetOpt
    ( ArgDescr (NoArg, ReqArg)
    , ArgOrder (RequireOrder)
    , OptDescr (Option)
    , getOpt
    , usageInfo
    )
import System.Environment (getArgs)
import System.Exit (exitFailure, exitSuccess)
import System.IO (hPutStrLn, stderr)

import Userauth.Cli

-- | The executable options: the database is a flag; the subcommand line
-- is the list of non-option arguments. RequireOrder: the exe's own
-- options come first, everything after the first subcommand word is
-- passed to 'userauthCli' verbatim (its own @--flags@ included).
data ExeOptions = ExeOptions
    { exeDb :: Maybe String
    , exeHelp :: Bool
    }

defaultExeOptions :: ExeOptions
defaultExeOptions =
    ExeOptions
        { exeDb = Nothing
        , exeHelp = False
        }

cliOptions :: [OptDescr (ExeOptions -> ExeOptions)]
cliOptions =
    [ Option [] ["db"] (ReqArg (\v o -> o {exeDb = Just v}) "FILE")
        "path of the sqlite database (required); its schema is owned by the application's -web executable, never migrated here"
    , Option ['h'] ["help"] (NoArg (\o -> o {exeHelp = True}))
        "show this help message and exit"
    ]

usageHeader :: String
usageHeader = "Usage: userauth-exe [OPTION...] SUBCOMMAND..."

usageFooter :: String
usageFooter =
    unlines
        [ ""
        , "Subcommands:"
        , "  bootstrap [--display-name=X] [--no-totp] [--write-secret=F]"
        , "      interactively create the first admin account (username and password asked)"
        , "  user create IDENT [--display-name=X] [--role=NAME]... [--no-totp] [--no-must-change] [--write-secret=F]"
        , "  user list | user show IDENT | user delete IDENT [--yes] | user password IDENT"
        , "  user totp enroll IDENT [--write-secret=F] | user totp exempt IDENT | user totp require IDENT"
        , "  role list | role create NAME [--description=X] [--read-all] [--write-all] [--self-read] [--self-write]"
        , "  role assign IDENT ROLE | role unassign IDENT ROLE"
        , "  group list | group create NAME | group delete NAME [--yes]"
        , "  group add IDENT GROUP | group remove IDENT GROUP"
        ]

main :: IO ()
main = do
    args <- getArgs
    let (flags, cmdArgs, errs) = getOpt RequireOrder cliOptions args
        opts = foldl (flip id) defaultExeOptions flags
    if exeHelp opts
        then do
            putStrLn (usageInfo usageHeader cliOptions)
            putStr usageFooter
            exitSuccess
        else if not (null errs)
            then do
                mapM_ (hPutStrLn stderr) errs
                hPutStrLn stderr (usageInfo usageHeader cliOptions)
                exitFailure
            else
                case exeDb opts of
                    Nothing -> do
                        hPutStrLn stderr "--db=FILE is required"
                        hPutStrLn stderr (usageInfo usageHeader cliOptions)
                        exitFailure
                    Just db -> do
                        env <- defaultCliEnv
                        result <- runSqlite (T.pack db) (userauthCli env (map T.pack cmdArgs))
                        case result of
                            Left err -> do
                                hPutStrLn stderr (T.unpack (describeCliError err))
                                exitFailure
                            Right out -> mapM_ (putStrLn . T.unpack) out
