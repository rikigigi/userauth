{-# LANGUAGE OverloadedStrings #-}
-- | The @role@ subcommands of the Admin CLI: @role
-- list / create / assign / unassign@ over the open connection.
module Userauth.Cli.Role
    ( cmdRoleList
    , cmdRoleCreate
    , cmdRoleAssign
    ) where

import Control.Monad.IO.Class (MonadIO, liftIO)
import Data.Text (Text)
import Data.Time.Clock (getCurrentTime)
import Database.Persist
    ( Entity (..)
    , SelectOpt (Asc)
    , selectFirst
    , selectList
    , (==.)
    )
import Database.Persist.Sql (SqlPersistT)

import qualified AuthModel
import qualified Db.Roles
import qualified Db.Users
import qualified Db.Versioned

import Userauth.Cli.Command (CliError (..), RoleOpts (..), roleLine)

cmdRoleList :: MonadIO m => SqlPersistT m (Either CliError [Text])
cmdRoleList = do
    roles <- selectList [] [Asc AuthModel.RoleName]
    pure (Right (map roleLine (map entityVal roles)))

cmdRoleCreate :: MonadIO m => RoleOpts -> SqlPersistT m (Either CliError [Text])
cmdRoleCreate ro = do
    now <- liftIO getCurrentTime
    let ctx = Db.Versioned.noActorCtx now
    eres <- Db.Roles.createRole
        ctx
        (roName ro)
        (roDescription ro)
        (roReadAll ro)
        (roWriteAll ro)
        (roSelfRead ro)
        (roSelfWrite ro)
    pure $ case eres of
        Left e -> Left (CliOpError e)
        Right _ -> Right ["Role \"" <> roName ro <> "\" created."]

cmdRoleAssign
    :: MonadIO m
    => Text
    -> Text
    -> Bool
    -> SqlPersistT m (Either CliError [Text])
cmdRoleAssign uident rname assign = do
    now <- liftIO getCurrentTime
    let ctx = Db.Versioned.noActorCtx now
    muser <- Db.Users.getUserByIdent uident
    mrole <- selectFirst [AuthModel.RoleName ==. rname] []
    case (muser, mrole) of
        (Nothing, _) -> pure (Left (CliOpError ("no user with ident \"" <> uident <> "\"")))
        (_, Nothing) -> pure (Left (CliOpError ("no role named \"" <> rname <> "\"")))
        (Just (Entity uid _), Just (Entity rid _)) -> do
            if assign
                then Db.Roles.assignRole ctx uid rid
                else Db.Roles.unassignRole ctx uid rid
            pure
                ( Right
                    [ ( if assign then "Role \"" <> rname <> "\" assigned to user \"" <> uident <> "\"."
                          else "Role \"" <> rname <> "\" removed from user \"" <> uident <> "\"."
                      )
                    ]
                )
