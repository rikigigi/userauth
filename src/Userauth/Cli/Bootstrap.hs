{-# LANGUAGE OverloadedStrings #-}
-- | The @bootstrap@ subcommand of the Admin CLI:
-- interactively ask the username and the password of the first admin
-- account and create it with the @admin@ role, over the interactive
-- 'CliEnv'. Idempotent seed: the system user and the base roles are
-- ensured first; an existing admin only produces a warning.
module Userauth.Cli.Bootstrap
    ( cmdBootstrap
    ) where

import Control.Monad.IO.Class (MonadIO, liftIO)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Time.Clock (getCurrentTime)
import Database.Persist
    ( Entity (..)
    , selectFirst
    , selectList
    , (==.)
    )
import Database.Persist.Sql (SqlPersistT)

import qualified AuthModel
import qualified Db.Roles
import qualified Db.Users
import qualified Db.Versioned

import Userauth.Cli.Command (BootstrapOpts (..), CliEnv (..), CliError (..))
import Userauth.Cli.User (createWithSecret)

cmdBootstrap
    :: MonadIO m
    => CliEnv
    -> BootstrapOpts
    -> SqlPersistT m (Either CliError [Text])
cmdBootstrap env (BootstrapOpts mDisplay noTotp mSecretFile) = do
    now <- liftIO getCurrentTime
    let ctx = Db.Versioned.noActorCtx now
    -- the idempotent generic seed: system user + admin role
    _ <- Db.Users.ensureSeedUser now
    madmin <- selectFirst [AuthModel.RoleName ==. "admin"] []
    case madmin of
        Nothing -> pure (Left (CliOpError "the admin role is missing after the seed"))
        Just (Entity adminKey _) -> do
            admins <- selectList [AuthModel.UserRoleRoleId ==. adminKey] []
            ident <- liftIO (cliAskLine env "Username: ")
            if T.null (T.strip ident)
                then pure (Left (CliOpError "the user ident must not be empty"))
                else do
                    out <- createWithSecret env ctx (T.strip ident) mDisplay [] [] noTotp False mSecretFile
                        "bootstrap: first admin created via userauth-exe"
                    case out of
                        Left err -> pure (Left err)
                        Right (uid, secretOut) -> do
                            Db.Roles.assignRole ctx uid adminKey
                            pure
                                ( Right
                                    ( [ "User \"" <> T.strip ident <> "\" created with the admin role (bootstrap)." ]
                                        ++ secretOut
                                        ++ [ "warning: an admin user already exists; bootstrap added another one"
                                           | not (null admins)
                                           ]
                                    )
                                )
