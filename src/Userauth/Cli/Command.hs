{-# LANGUAGE OverloadedStrings #-}
-- | The pure command layer of the Admin CLI: the
-- subcommand-line → 'CliCommand' parser, the 'CliError' rendering and
-- the pure output-line renderers ('roleLine', 'totpStatus', ...),
-- together with the shared types ('CliEnv', 'CliCommand', the option
-- records, 'CliError'). This module performs no IO beyond the
-- interactive answers isolated in the 'CliEnv' record, and never
-- touches the database: the effect modules ("Userauth.Cli.Bootstrap",
-- "Userauth.Cli.User", "Userauth.Cli.Role", "Userauth.Cli.Group") and
-- the "Userauth.Cli" facade build on top of it.
module Userauth.Cli.Command
    ( CliEnv (..)
    , CliCommand (..)
    , CreateUserOpts (..)
    , BootstrapOpts (..)
    , RoleOpts (..)
    , CliError (..)
    , describeCliError
    , parseCli
    , subjectText
    , totpStatus
    , loginState
    , yn
    , roleLine
    ) where

import Control.Monad (foldM)
import Data.Maybe (isJust, mapMaybe)
import Data.Text (Text)
import qualified Data.Text as T

import qualified AuthModel
import qualified DbAuth

-- | The interactive environment of the CLI: where the answers come from.
-- The facade's 'Userauth.Cli.defaultCliEnv' reads them from
-- stdin/stdout (prompts on a terminal, plain lines when piped); tests
-- supply pure implementations.
data CliEnv = CliEnv
    { cliAskLine :: Text -> IO Text
    -- ^ prompt label -> one answer line (the username of 'CmdBootstrap')
    , cliAskPassword :: IO Text
    -- ^ read a new password: on a terminal prompted twice with echo off,
    -- a single line when piped (the facade's promptPassword)
    , cliConfirm :: Text -> IO Bool
    -- ^ a yes/no question (the user delete / group delete confirmation);
    -- the question text carries the [y/N] hint
    }

-- | The options of @user create@. Hosts with their own typed flags (like
-- a host executable's @--create-user@) build this record directly; the
-- subcommand parser produces it from the command line.
data CreateUserOpts = CreateUserOpts
    { cuoIdent :: Text
    , cuoDisplayName :: Maybe Text
    , cuoSubjects :: [DbAuth.Subject]
    -- ^ owning-subject links; host-specific (e.g. a host's own subject
    -- link flag), resolved by the host, not by the CLI
    , cuoRoles :: [Text]
    -- ^ role NAMES, resolved against the database by the CLI
    , cuoNoTotp :: Bool
    , cuoMustChange :: Bool
    -- ^ true unless @--no-must-change@: a password handed out by an
    -- admin must be changed at first login ('CmdBootstrap' passes False:
    -- the password is chosen interactively)
    , cuoWriteSecret :: Maybe FilePath
    }
    deriving (Eq, Show)

-- | The options of @bootstrap@.
data BootstrapOpts = BootstrapOpts
    { boDisplayName :: Maybe Text
    , boNoTotp :: Bool
    , boWriteSecret :: Maybe FilePath
    }
    deriving (Eq, Show)

-- | The options of @role create@.
data RoleOpts = RoleOpts
    { roName :: Text
    , roDescription :: Maybe Text
    , roReadAll :: Bool
    , roWriteAll :: Bool
    , roSelfRead :: Bool
    , roSelfWrite :: Bool
    }
    deriving (Eq, Show)

-- | The subcommands of the Admin CLI.
data CliCommand
    = CmdBootstrap BootstrapOpts
    | CmdUserCreate CreateUserOpts
    | CmdUserList
    | CmdUserShow Text
    | CmdUserDelete Text Bool -- ^ ident, --yes
    | CmdUserPassword Text
    | CmdUserTotpEnroll Text (Maybe FilePath)
    | CmdUserTotpExempt Text
    | CmdUserTotpRequire Text
    | CmdRoleList
    | CmdRoleCreate RoleOpts
    | CmdRoleAssign Text Text -- ^ user ident, role name
    | CmdRoleUnassign Text Text
    | CmdGroupList
    | CmdGroupCreate Text
    | CmdGroupDelete Text Bool -- ^ name, --yes
    | CmdGroupAdd Text Text -- ^ user ident, group name
    | CmdGroupRemove Text Text
    deriving (Eq, Show)

-- | Why an Admin CLI run failed. Every constructor carries a
-- human-readable message ('describeCliError').
data CliError
    = CliArgError Text
    -- ^ the subcommand line is malformed
    | CliSchemaMissing Text
    -- ^ the database has no userauth schema (the CLI never migrates,
    -- ADR-0003)
    | CliOpError Text
    -- ^ a domain failure: unknown user/role/group, duplicate ident,
    -- empty password, refused deletion, ...
    deriving (Eq, Show)

-- | The human-readable form of a failure, for the host's stderr.
describeCliError :: CliError -> Text
describeCliError err = "userauth CLI: " <> case err of
    CliArgError t -> t
    CliSchemaMissing t -> t
    CliOpError t -> t

-- | One owning-subject link of a user, rendered for the output lines.
subjectText :: DbAuth.Subject -> Text
subjectText s = DbAuth.subjectEntity s <> ":" <> T.pack (show (DbAuth.subjectKey s))

-- | The TOTP state of a user, as shown in the user lines.
totpStatus :: AuthModel.User -> Text
totpStatus u
    | AuthModel.userTotpExempt u = "exempt"
    | isJust (AuthModel.userTotpSecret u) = "active"
    | isJust (AuthModel.userTotpPendingSecret u) = "pending"
    | otherwise = "none"

-- | The login state of a user, as shown in the user lines.
loginState :: AuthModel.User -> Text
loginState u = if isJust (AuthModel.userPasswordHash u) then "enabled" else "disabled"

-- | yes/no, as shown in the user and role lines.
yn :: Bool -> Text
yn b = if b then "yes" else "no"

-- | The one-line rendering of a role (the @role list@ output).
roleLine :: AuthModel.Role -> Text
roleLine r =
    AuthModel.roleName r
        <> "  readAll=" <> yn (AuthModel.roleReadAll r)
        <> " writeAll=" <> yn (AuthModel.roleWriteAll r)
        <> " selfRead=" <> yn (AuthModel.roleSelfRead r)
        <> " selfWrite=" <> yn (AuthModel.roleSelfWrite r)
        <> maybe "" ("  -- " <>) (AuthModel.roleDescription r)

-- | The command-line parser -------------------------------------------------

-- | Parse the subcommand line.
parseCli :: [Text] -> Either Text CliCommand
parseCli [] = Left "no subcommand given (expected bootstrap, user, role or group)"
parseCli (cmd : rest) = case cmd of
    "bootstrap" -> parseBootstrap rest
    "user" -> parseUser rest
    "role" -> parseRole rest
    "group" -> parseGroup rest
    other -> Left ("unknown subcommand \"" <> other <> "\" (expected bootstrap, user, role or group)")

-- | Split a subcommand's arguments into positionals, flags (@--name@)
-- and valued options (@--name=value@).
data ArgLine = ArgLine
    { alPos :: [Text]
    , alFlags :: [Text]
    , alOpts :: [(Text, Text)]
    }

collectArgs :: [Text] -> Either Text ArgLine
collectArgs = foldM step (ArgLine [] [] [])
  where
    step acc a
        | Just rest <- T.stripPrefix "--" a =
            case T.break (== '=') rest of
                (name, "") -> Right acc {alFlags = alFlags acc ++ [name]}
                (name, eqval) -> Right acc {alOpts = alOpts acc ++ [(name, T.drop 1 eqval)]}
        | otherwise = Right acc {alPos = alPos acc ++ [a]}

-- | Reject options the subcommand does not take.
checkArgs :: [Text] -> [Text] -> ArgLine -> Either Text ArgLine
checkArgs allowedFlags allowedOpts al =
    case filter (`notElem` allowedFlags) (alFlags al) of
        bad@(_ : _) -> Left ("unknown option(s) " <> T.intercalate ", " (map ("--" <>) bad))
        [] ->
            case filter ((`notElem` allowedOpts) . fst) (alOpts al) of
                bad@(_ : _) -> Left ("unknown option(s) " <> T.intercalate ", " (map (("--" <>) . fst) bad))
                [] -> Right al

exactlyOnePositional :: Text -> ArgLine -> Either Text Text
exactlyOnePositional what al = case alPos al of
    [x] -> Right x
    [] -> Left ("missing " <> what)
    _ -> Left ("too many arguments (expected exactly one " <> what <> ")")

noPositionals :: ArgLine -> Either Text ()
noPositionals al = case alPos al of
    [] -> Right ()
    (stray : _) -> Left ("unexpected argument \"" <> stray <> "\"")

parseBootstrap :: [Text] -> Either Text CliCommand
parseBootstrap rest = do
    al <- checkArgs ["no-totp"] ["display-name", "write-secret"] =<< collectArgs rest
    _ <- noPositionals al
    pure (CmdBootstrap BootstrapOpts
        { boDisplayName = lookup "display-name" (alOpts al)
        , boNoTotp = "no-totp" `elem` alFlags al
        , boWriteSecret = T.unpack <$> lookup "write-secret" (alOpts al)
        })

parseUser :: [Text] -> Either Text CliCommand
parseUser [] = Left "missing user subcommand (expected create, list, show, delete, password or totp)"
parseUser (sub : rest) = case sub of
    "create" -> do
        al <- checkArgs ["no-totp", "no-must-change"] ["display-name", "role", "write-secret"] =<< collectArgs rest
        ident <- exactlyOnePositional "user ident" al
        pure (CmdUserCreate CreateUserOpts
            { cuoIdent = ident
            , cuoDisplayName = lookup "display-name" (alOpts al)
            , cuoSubjects = []
            , cuoRoles = mapMaybe (\(k, v) -> if k == "role" then Just v else Nothing) (alOpts al)
            , cuoNoTotp = "no-totp" `elem` alFlags al
            , cuoMustChange = not ("no-must-change" `elem` alFlags al)
            , cuoWriteSecret = T.unpack <$> lookup "write-secret" (alOpts al)
            })
    "list" -> do
        al <- collectArgs rest
        _ <- noPositionals al
        _ <- checkArgs [] [] al
        pure CmdUserList
    "show" -> do
        al <- checkArgs [] [] =<< collectArgs rest
        CmdUserShow <$> exactlyOnePositional "user ident" al
    "delete" -> do
        al <- checkArgs ["yes"] [] =<< collectArgs rest
        ident <- exactlyOnePositional "user ident" al
        pure (CmdUserDelete ident ("yes" `elem` alFlags al))
    "password" -> do
        al <- checkArgs [] [] =<< collectArgs rest
        CmdUserPassword <$> exactlyOnePositional "user ident" al
    "totp" -> parseUserTotp rest
    other -> Left ("unknown user subcommand \"" <> other <> "\" (expected create, list, show, delete, password or totp)")

parseUserTotp :: [Text] -> Either Text CliCommand
parseUserTotp [] = Left "missing totp subcommand (expected enroll, exempt or require)"
parseUserTotp (sub : rest) = case sub of
    "enroll" -> do
        al <- checkArgs [] ["write-secret"] =<< collectArgs rest
        ident <- exactlyOnePositional "user ident" al
        pure (CmdUserTotpEnroll ident (T.unpack <$> lookup "write-secret" (alOpts al)))
    "exempt" -> do
        al <- checkArgs [] [] =<< collectArgs rest
        CmdUserTotpExempt <$> exactlyOnePositional "user ident" al
    "require" -> do
        al <- checkArgs [] [] =<< collectArgs rest
        CmdUserTotpRequire <$> exactlyOnePositional "user ident" al
    other -> Left ("unknown totp subcommand \"" <> other <> "\" (expected enroll, exempt or require)")

parseRole :: [Text] -> Either Text CliCommand
parseRole [] = Left "missing role subcommand (expected list, create, assign or unassign)"
parseRole (sub : rest) = case sub of
    "list" -> do
        al <- collectArgs rest
        _ <- noPositionals al
        _ <- checkArgs [] [] al
        pure CmdRoleList
    "create" -> do
        al <- checkArgs ["read-all", "write-all", "self-read", "self-write"] ["description"] =<< collectArgs rest
        name <- exactlyOnePositional "role name" al
        pure (CmdRoleCreate RoleOpts
            { roName = name
            , roDescription = lookup "description" (alOpts al)
            , roReadAll = "read-all" `elem` alFlags al
            , roWriteAll = "write-all" `elem` alFlags al
            , roSelfRead = "self-read" `elem` alFlags al
            , roSelfWrite = "self-write" `elem` alFlags al
            })
    "assign" -> twoPositionals "user ident" "role name" CmdRoleAssign rest
    "unassign" -> twoPositionals "user ident" "role name" CmdRoleUnassign rest
    other -> Left ("unknown role subcommand \"" <> other <> "\" (expected list, create, assign or unassign)")

parseGroup :: [Text] -> Either Text CliCommand
parseGroup [] = Left "missing group subcommand (expected list, create, delete, add or remove)"
parseGroup (sub : rest) = case sub of
    "list" -> do
        al <- collectArgs rest
        _ <- noPositionals al
        _ <- checkArgs [] [] al
        pure CmdGroupList
    "create" -> do
        al <- checkArgs [] [] =<< collectArgs rest
        CmdGroupCreate <$> exactlyOnePositional "group name" al
    "delete" -> do
        al <- checkArgs ["yes"] [] =<< collectArgs rest
        name <- exactlyOnePositional "group name" al
        pure (CmdGroupDelete name ("yes" `elem` alFlags al))
    "add" -> twoPositionals "user ident" "group name" CmdGroupAdd rest
    "remove" -> twoPositionals "user ident" "group name" CmdGroupRemove rest
    other -> Left ("unknown group subcommand \"" <> other <> "\" (expected list, create, delete, add or remove)")

twoPositionals :: Text -> Text -> (Text -> Text -> CliCommand) -> [Text] -> Either Text CliCommand
twoPositionals what1 what2 mk rest = do
    al <- checkArgs [] [] =<< collectArgs rest
    case alPos al of
        [a, b] -> pure (mk a b)
        [] -> Left ("missing " <> what1 <> " and " <> what2)
        [_] -> Left ("missing " <> what2)
        _ -> Left ("too many arguments (expected exactly " <> what1 <> " and " <> what2 <> ")")
