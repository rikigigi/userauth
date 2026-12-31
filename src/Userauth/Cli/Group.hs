{-# LANGUAGE OverloadedStrings #-}
-- | The @group@ subcommands of the Admin CLI: @group
-- list / create / delete / add / remove@ over the open connection,
-- taking the interactive 'CliEnv' for the delete confirmation.
module Userauth.Cli.Group
    ( cmdGroupList
    , cmdGroupCreate
    , cmdGroupDelete
    , cmdGroupMember
    ) where

import Control.Monad (forM)
import Control.Monad.IO.Class (MonadIO, liftIO)
import Data.List (sort)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Time.Clock (getCurrentTime)
import Database.Persist (Entity (..), get)
import Database.Persist.Sql (SqlPersistT)

import qualified AuthModel
import qualified Db.Groups
import qualified Db.Users
import qualified Db.Versioned

import Userauth.Cli.Command (CliEnv (..), CliError (..))

cmdGroupList :: MonadIO m => SqlPersistT m (Either CliError [Text])
cmdGroupList = do
    groups <- Db.Groups.listGroups
    groupLines <- forM groups $ \(Entity gid g) -> do
        members <- Db.Groups.groupMembers gid
        idents <- forM members $ \(Entity _ ug) -> do
            mu <- get (AuthModel.userGroupUserId ug)
            pure (maybe "?" AuthModel.userIdent mu)
        pure
            ( AuthModel.groupName g
                <> ": "
                <> if null idents then "(no members)" else T.intercalate ", " (sort idents)
            )
    pure (Right groupLines)

cmdGroupCreate :: MonadIO m => Text -> SqlPersistT m (Either CliError [Text])
cmdGroupCreate name = do
    now <- liftIO getCurrentTime
    let ctx = Db.Versioned.noActorCtx now
    eres <- Db.Groups.createGroup ctx name
    pure $ case eres of
        Left e -> Left (CliOpError e)
        Right _ -> Right ["Group \"" <> name <> "\" created."]

cmdGroupDelete
    :: MonadIO m
    => CliEnv
    -> Text
    -> Bool
    -> SqlPersistT m (Either CliError [Text])
cmdGroupDelete env name yesFlag = do
    now <- liftIO getCurrentTime
    let ctx = Db.Versioned.noActorCtx now
    mg <- Db.Groups.getGroupByName name
    case mg of
        Nothing -> pure (Left (CliOpError ("no group named \"" <> name <> "\"")))
        Just (Entity gid _) -> do
            confirmed <-
                if yesFlag
                    then pure True
                    else liftIO (cliConfirm env ("delete group \"" <> name <> "\" (and its memberships)?"))
            if not confirmed
                then pure (Right ["delete aborted."])
                else do
                    eres <- Db.Groups.removeGroup ctx gid
                    pure $ case eres of
                        Left e -> Left (CliOpError e)
                        Right () -> Right ["Group \"" <> name <> "\" deleted."]

cmdGroupMember
    :: MonadIO m
    => Text
    -> Text
    -> Bool
    -> SqlPersistT m (Either CliError [Text])
cmdGroupMember uident gname add = do
    now <- liftIO getCurrentTime
    let ctx = Db.Versioned.noActorCtx now
    muser <- Db.Users.getUserByIdent uident
    mg <- Db.Groups.getGroupByName gname
    case (muser, mg) of
        (Nothing, _) -> pure (Left (CliOpError ("no user with ident \"" <> uident <> "\"")))
        (_, Nothing) -> pure (Left (CliOpError ("no group named \"" <> gname <> "\"")))
        (Just (Entity uid _), Just (Entity gid _)) -> do
            if add
                then do
                    eres <- Db.Groups.addGroupMember ctx uid gid
                    pure $ case eres of
                        Left e -> Left (CliOpError e)
                        Right _ -> Right ["User \"" <> uident <> "\" added to group \"" <> gname <> "\"."]
                else do
                    Db.Groups.removeGroupMember ctx uid gid
                    pure (Right ["User \"" <> uident <> "\" removed from group \"" <> gname <> "\"."])
