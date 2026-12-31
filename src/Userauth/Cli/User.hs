{-# LANGUAGE OverloadedStrings #-}
-- | The @user@ subcommands of the Admin CLI: the
-- effectful database work of @user create / list / show / delete /
-- password / totp ...@, taking the interactive 'CliEnv'. Also hosts
-- the shared create-with-secret path ('createWithSecret') and the
-- TOTP secret-file writer ('writeSecretFile') used by
-- "Userauth.Cli.Bootstrap" and re-exported by the "Userauth.Cli"
-- facade.
module Userauth.Cli.User
    ( writeSecretFile
    , createWithSecret
    , cmdUserCreate
    , cmdUserList
    , cmdUserShow
    , cmdUserDelete
    , cmdUserPassword
    , cmdTotpEnroll
    , cmdTotpExempt
    ) where

import Control.Monad (forM, forM_)
import Control.Monad.IO.Class (MonadIO, liftIO)
import Data.Aeson (Value)
import Data.List (sort)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Time.Clock (getCurrentTime)
import Database.Persist
    ( Entity (..)
    , SelectOpt (Asc)
    , get
    , selectFirst
    , selectList
    , update
    , (==.)
    , (=.)
    )
import Database.Persist.Sql (SqlPersistT, fromSqlKey)
import System.Posix.Files (ownerModes, setFileMode)

import qualified Auth
import qualified AuthModel
import qualified Db.Roles
import qualified Db.Users
import qualified Db.Versioned
import qualified DbAuth

import Userauth.Cli.Command
    ( CliEnv (..)
    , CliError (..)
    , CreateUserOpts (..)
    , loginState
    , subjectText
    , totpStatus
    , yn
    )

-- | Write the TOTP secret material (otpauth URI + Base32 secret) to a
-- file. The file must not be readable by others: it holds the
-- second-factor secret in clear, so it is set owner-only (0600) after
-- the write.
writeSecretFile :: FilePath -> Text -> Text -> IO ()
writeSecretFile path uri secret = do
    writeFile path (T.unpack uri ++ "\n" ++ T.unpack secret ++ "\n")
    setFileMode path ownerModes

-- | The output lines of a freshly generated TOTP secret: the ASCII QR
-- code scannable by smartphone authenticator apps, the otpauth URI and
-- the Base32 secret, plus the optional 0600 secret file.
secretLines :: Text -> Text -> Maybe FilePath -> IO [Text]
secretLines ident secret mfile = do
    let uri = Auth.otpauthUri ident secret
    forM_ mfile $ \path -> writeSecretFile path uri secret
    pure
        ( [ "Scan this QR code with your authenticator app:"
          , maybe "warning: the QR code could not be generated" id (Auth.qrAscii uri)
          , "otpauth URI: " <> uri
          , "Base32 secret: " <> secret
          ]
            ++ maybe [] (\p -> ["Secret written to " <> T.pack p <> ": delete the file once the app is set up."]) mfile
        )

-- | The shared create path of bootstrap and @user create@: prompt the
-- password, generate the credentials, create the user through the
-- audited library function, assign the roles, render the secret. The
-- audit note names the CLI operation.
createWithSecret
    :: MonadIO m
    => CliEnv
    -> Db.Versioned.AuditCtx
    -> Text
    -> Maybe Text
    -> [DbAuth.Subject]
    -> [AuthModel.RoleId]
    -> Bool
    -> Bool
    -> Maybe FilePath
    -> Text
    -> SqlPersistT m (Either CliError (AuthModel.UserId, [Text]))
createWithSecret env ctx ident mDisplay subjects roleKeys noTotp mustChange mSecretFile note =
    if T.null (T.strip ident)
        then pure (Left (CliOpError "the user ident must not be empty"))
        else do
            pw <- liftIO (cliAskPassword env)
            if T.null pw
                then pure (Left (CliOpError "the password must not be empty"))
                else do
                    hash <- liftIO (Auth.hashPasswordText pw)
                    msecret <-
                        if noTotp
                            then pure Nothing
                            else Just . Auth.base32Encode <$> liftIO Auth.newTotpSecret
                    euid <- Db.Users.createUser ctx note Db.Users.NewUser
                        { Db.Users.nuIdent = T.strip ident
                        , Db.Users.nuDisplayName = fromMaybe (T.strip ident) mDisplay
                        , Db.Users.nuSubjects = subjects
                        , Db.Users.nuPasswordHash = Just hash
                        , Db.Users.nuTotpSecret = msecret
                        , Db.Users.nuMustChangePassword = mustChange
                        , Db.Users.nuTotpExempt = noTotp
                        }
                    case euid of
                        Left e -> pure (Left (CliOpError e))
                        Right uid -> do
                            forM_ roleKeys (Db.Roles.assignRole ctx uid)
                            secretOut <- case msecret of
                                Nothing -> pure ["TOTP second factor disabled (--no-totp)."]
                                Just s -> liftIO (secretLines (T.strip ident) s mSecretFile)
                            pure (Right (uid, secretOut))

cmdUserCreate
    :: MonadIO m
    => CliEnv
    -> CreateUserOpts
    -> SqlPersistT m (Either CliError [Text])
cmdUserCreate env cuo = do
    now <- liftIO getCurrentTime
    let ctx = Db.Versioned.noActorCtx now
    -- resolve the role names first: fail before prompting anything
    roleKeys <- forM (cuoRoles cuo) $ \rn -> do
        mr <- selectFirst [AuthModel.RoleName ==. rn] []
        pure (rn, fmap entityKey mr)
    case [rn | (rn, Nothing) <- roleKeys] of
        (bad : _) -> pure (Left (CliOpError ("no role named \"" <> bad <> "\"")))
        [] -> do
            out <- createWithSecret
                env
                ctx
                (cuoIdent cuo)
                (cuoDisplayName cuo)
                (cuoSubjects cuo)
                [k | (_, Just k) <- roleKeys]
                (cuoNoTotp cuo)
                (cuoMustChange cuo)
                (cuoWriteSecret cuo)
                "created via userauth-exe (user create)"
            case out of
                Left err -> pure (Left err)
                Right (_uid, secretOut) ->
                    pure (Right (["User \"" <> cuoIdent cuo <> "\" created."] ++ secretOut))

cmdUserList :: MonadIO m => SqlPersistT m (Either CliError [Text])
cmdUserList = do
    users <- selectList [] [Asc AuthModel.UserIdent]
    userLines <- forM users renderUserLine
    pure (Right userLines)

cmdUserShow :: MonadIO m => Text -> SqlPersistT m (Either CliError [Text])
cmdUserShow ident = do
    muser <- Db.Users.getUserByIdent ident
    case muser of
        Nothing -> pure (Left (CliOpError ("no user with ident \"" <> ident <> "\"")))
        Just e@(Entity uid u) -> do
            line <- renderUserLine e
            roles <- rolesOfUser uid
            subjs <- Db.Users.getUserSubjects uid
            pure
                ( Right
                    ( [ "ident:         " <> AuthModel.userIdent u
                      , "display name:  " <> AuthModel.userDisplayName u
                      , "row id:        " <> T.pack (show (fromSqlKey uid))
                      , "roles:         " <> T.intercalate ", " roles
                      , "subjects:      " <> T.intercalate ", " (map subjectText subjs)
                      , "totp:          " <> totpStatus u
                      , "must change pw: " <> yn (AuthModel.userMustChangePassword u)
                      , "login:         " <> loginState u
                      , "created at:    " <> T.pack (show (AuthModel.userCreatedAt u))
                      , line
                      ]
                    )
                )

cmdUserDelete
    :: MonadIO m
    => CliEnv
    -> Text
    -> Bool
    -> SqlPersistT m (Either CliError [Text])
cmdUserDelete env ident yesFlag = do
    now <- liftIO getCurrentTime
    let ctx = Db.Versioned.noActorCtx now
    muser <- Db.Users.getUserByIdent ident
    case muser of
        Nothing -> pure (Left (CliOpError ("no user with ident \"" <> ident <> "\"")))
        Just (Entity uid _) -> do
            confirmed <-
                if yesFlag
                    then pure True
                    else liftIO (cliConfirm env ("delete user \"" <> ident <> "\"?"))
            if not confirmed
                then pure (Right ["delete aborted."])
                else do
                    eres <- Db.Users.deleteUser ctx uid
                    pure $ case eres of
                        Left e -> Left (CliOpError e)
                        Right () -> Right ["User \"" <> ident <> "\" deleted."]

cmdUserPassword
    :: MonadIO m
    => CliEnv
    -> Text
    -> SqlPersistT m (Either CliError [Text])
cmdUserPassword env ident = do
    now <- liftIO getCurrentTime
    let ctx = Db.Versioned.noActorCtx now
    muser <- Db.Users.getUserByIdent ident
    case muser of
        Nothing -> pure (Left (CliOpError ("no user with ident \"" <> ident <> "\"")))
        Just (Entity uid _) -> do
            pw <- liftIO (cliAskPassword env)
            if T.null pw
                then pure (Left (CliOpError "the password must not be empty"))
                else do
                    hash <- liftIO (Auth.hashPasswordText pw)
                    Db.Users.setUserPassword ctx uid (Just hash)
                    pure (Right ["Password of \"" <> ident <> "\" reset (must change at next login)."])

cmdTotpEnroll
    :: MonadIO m
    => Text
    -> Maybe FilePath
    -> SqlPersistT m (Either CliError [Text])
cmdTotpEnroll ident mfile = do
    now <- liftIO getCurrentTime
    muser <- Db.Users.getUserByIdent ident
    case muser of
        Nothing -> pure (Left (CliOpError ("no user with ident \"" <> ident <> "\"")))
        Just (Entity uid u) -> do
            secret <- Auth.base32Encode <$> liftIO Auth.newTotpSecret
            update
                uid
                [ AuthModel.UserTotpSecret =. Just secret
                , AuthModel.UserTotpPendingSecret =. Nothing
                , AuthModel.UserTotpLastStep =. Nothing
                ]
            Db.Versioned.auditRow
                "User"
                (fromSqlKey uid)
                ("user:" <> ident <> "#" <> T.pack (show (fromSqlKey uid)))
                "update"
                Nothing
                now
                (Just "TOTP secret re-generated via userauth-exe (user totp enroll)")
                Nothing
                (Nothing :: Maybe Value)
                (Just u {AuthModel.userTotpSecret = Just secret})
            secretOut <- liftIO (secretLines ident secret mfile)
            pure (Right (["TOTP secret re-generated for \"" <> ident <> "\"."] ++ secretOut))

cmdTotpExempt
    :: MonadIO m
    => Text
    -> Bool
    -> SqlPersistT m (Either CliError [Text])
cmdTotpExempt ident exempt = do
    now <- liftIO getCurrentTime
    muser <- Db.Users.getUserByIdent ident
    case muser of
        Nothing -> pure (Left (CliOpError ("no user with ident \"" <> ident <> "\"")))
        Just (Entity uid _) -> do
            Db.Users.setUserTotpExemption Nothing now uid exempt
            pure
                ( Right
                    [ "User \"" <> ident <> "\" "
                        <> ( if exempt
                                then "is now exempt from TOTP (its secrets were cleared)."
                                else "must enroll a TOTP secret from the web /account page."
                           )
                    ]
                )

rolesOfUser :: MonadIO m => AuthModel.UserId -> SqlPersistT m [Text]
rolesOfUser uid = do
    ms <- selectList [AuthModel.UserRoleUserId ==. uid] []
    rs <- mapM (get . AuthModel.userRoleRoleId . entityVal) ms
    pure (sort [AuthModel.roleName r | Just r <- rs])

renderUserLine :: MonadIO m => Entity AuthModel.User -> SqlPersistT m Text
renderUserLine (Entity uid u) = do
    roles <- rolesOfUser uid
    subjs <- Db.Users.getUserSubjects uid
    pure
        ( T.intercalate
            " | "
            [ AuthModel.userIdent u
            , AuthModel.userDisplayName u
            , "roles=" <> T.intercalate "," roles
            , "subjects=" <> T.intercalate "," (map subjectText subjs)
            , "totp=" <> totpStatus u
            , "must-change=" <> yn (AuthModel.userMustChangePassword u)
            , "login=" <> loginState u
            ]
        )
