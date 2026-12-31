{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
-- | User rows and the login audit trail: creation, credentials, TOTP
-- replay guard, the self-service account operations (password change, TOTP
-- enrollment) and the seed/bootstrap user.
module Db.Users
    ( NewUser (..)
    , ensureSeedUser
    , createUser
    , setUserPassword
    , changeOwnPassword
    , deleteUser
    , setTotpPending
    , confirmTotp
    , setUserTotpExemption
    , getUserByIdent
    , acceptTotpStep
    , auditLogin
    , auditLoginFailed
    , ensureUserSubject
    , ensureUserSubjectRow
    , getUserSubjects
    , setUserSubjects
    ) where

import Control.Monad (forM_, when)
import Control.Monad.IO.Class (MonadIO, liftIO)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Time.Clock (UTCTime)
import Data.Word (Word64)
import Data.Aeson (Value)
import Database.Persist
    ( Entity (..)
    , Key
    , PersistValue (..)
    , delete
    , deleteWhere
    , get
    , insert
    , insert_
    , selectFirst
    , selectList
    , update
    , (==.)
    , (=.)
    )
import Database.Persist.Sql
    ( SqlPersistT
    , Single (..)
    , fromSqlKey
    , rawExecute
    , rawSql
    )
import qualified AuthModel
import qualified Auth
import qualified DbAuth

import Db.Versioned (AuditCtx (..), assertWrite, auditRow)
import Db.Roles (ensureRole, ensureRoleMembership)

-- | The payload of 'createUser': the identity, the credentials and the two
-- account-state flags (the caller decides whether the fresh user must
-- change the password at first login and whether they may skip TOTP - see
-- the User entity comments).
data NewUser = NewUser
    { nuIdent :: Text
    , nuDisplayName :: Text
    , nuSubjects :: [DbAuth.Subject] -- ^ the owning-subject links (self scope)
    , nuPasswordHash :: Maybe Text -- ^ Argon2id PHC hash; Nothing = login disabled
    , nuTotpSecret :: Maybe Text -- ^ Base32 secret; Nothing = no second factor yet
    , nuMustChangePassword :: Bool
    , nuTotpExempt :: Bool
    }

-- | The audit entry of every user write: entity \"User\", the display key
-- of the user (ident#row), the given action and note. No before/after
-- snapshot: credential material must never reach the audit trail (and
-- the other user columns are readable from the user row itself).
auditUser
    :: MonadIO m
    => AuditCtx
    -> Key AuthModel.User
    -> Text  -- ^ action
    -> Text  -- ^ note
    -> SqlPersistT m ()
auditUser (AuditCtx actor now mip) uid action note = do
    mu <- get uid
    forM_ mu $ \u ->
        auditRow
            "User"
            (fromSqlKey uid)
            ("user:" <> AuthModel.userIdent u <> "#" <> T.pack (show (fromSqlKey uid)))
            action
            actor
            now
            (Just note)
            mip
            (Nothing :: Maybe Value)
            (Nothing :: Maybe Value)

-- | The user that owns changes made outside the web application (imports,
-- CLI). Creates it on first use, together with the @admin@ role and the
-- system user's admin membership. Idempotent: every piece is looked up
-- before insertion. Application-specific roles and grants are seeded by
-- the application on top of this (see 'ensureRole' /
-- 'ensureRoleMembership' / 'ensureRoleGrant').
ensureSeedUser :: MonadIO m => UTCTime -> SqlPersistT m (Key AuthModel.User)
ensureSeedUser now = do
    msys <- selectFirst [AuthModel.UserIdent ==. "system"] []
    uid <- case msys of
        Just (Entity uid _) -> pure uid
        Nothing -> insert AuthModel.User
            { AuthModel.userIdent = "system"
            , AuthModel.userDisplayName = "System user"
            , AuthModel.userPasswordHash = Nothing
            , AuthModel.userTotpSecret = Nothing
            , AuthModel.userTotpLastStep = Nothing
            , AuthModel.userTotpPendingSecret = Nothing
            , AuthModel.userMustChangePassword = False
            , AuthModel.userTotpExempt = True
            , AuthModel.userCreatedAt = now
            }
    adminKey <- ensureRole now "admin" "Full access to every table"
        False True False False
    _ <- ensureRoleMembership now uid adminKey
    pure uid

-- Authentication ---------------------------------------------------------------
--
-- Users are created from the command line and from the admin UI; the login
-- flow lives in the web application. Credential material (password hash,
-- TOTP secret) is stored ONLY in the "user" row: audit entries about users
-- never contain it.

-- | Create a login user with its credentials and account state. Fails with
-- 'Left' on an empty or duplicated ident. Audited as a user creation with
-- the given actor, note and client IP (the CLI bootstrap path passes
-- @Nothing@).
createUser
    :: MonadIO m
    => AuditCtx
    -> Text  -- ^ audit note
    -> NewUser
    -> SqlPersistT m (Either Text (Key AuthModel.User))
createUser (AuditCtx actor now mip) note nu
    | T.null (nuIdent nu) = pure (Left "user ident must not be empty")
    | otherwise = do
        -- creating a row no grant can name requires a table-scope write
        assertWrite actor (DbAuth.Target "User" Nothing Nothing)
        m <- selectFirst [AuthModel.UserIdent ==. nuIdent nu] []
        case m of
            Just _ -> pure (Left ("user already exists: " <> nuIdent nu))
            Nothing -> do
                k <- insert AuthModel.User
                    { AuthModel.userIdent = nuIdent nu
                    , AuthModel.userDisplayName = nuDisplayName nu
                    , AuthModel.userPasswordHash = nuPasswordHash nu
                    , AuthModel.userTotpSecret = nuTotpSecret nu
                    , AuthModel.userTotpLastStep = Nothing
                    , AuthModel.userTotpPendingSecret = Nothing
                    , AuthModel.userMustChangePassword = nuMustChangePassword nu
                    , AuthModel.userTotpExempt = nuTotpExempt nu
                    , AuthModel.userCreatedAt = now
                    }
                mapM_ (ensureUserSubjectRow now k) (nuSubjects nu)
                auditUser (AuditCtx actor now mip) k "create" note
                pure (Right k)

-- | Replace (or clear) a user's password (the admin reset). Audited as a
-- user update with the client IP; the audit entry never contains
-- credential material (the hash lives only in the user row). 'Nothing'
-- disables the login. Setting a new password always re-arms
-- @mustChangePassword@: a password chosen by somebody else must be changed
-- by the user before anything else is usable.
setUserPassword
    :: MonadIO m
    => AuditCtx
    -> Key AuthModel.User
    -> Maybe Text  -- ^ new Argon2id PHC hash; Nothing = login disabled
    -> SqlPersistT m ()
setUserPassword (AuditCtx actor now mip) uid mHash = do
    assertWrite actor (DbAuth.Target "User" (Just (fromSqlKey uid)) Nothing)
    mu <- get uid
    forM_ mu $ \_ -> do
        update uid
            [ AuthModel.UserPasswordHash =. mHash
            , AuthModel.UserMustChangePassword =. maybe False (const True) mHash
            ]
        auditUser
            (AuditCtx actor now mip)
            uid
            "update"
            (if maybe True T.null mHash then "login disabled" else "password reset")

-- | The self-service password change (the \/account\/password page). The
-- acting user can only be the target user: this is not an admin write and
-- needs no User write grant - proving knowledge of the current password IS
-- the authorization. The new password must differ from the current one.
-- On success @mustChangePassword@ is cleared, so the account is usable
-- again after an admin reset or a fresh creation.
changeOwnPassword
    :: MonadIO m
    => Key AuthModel.User  -- ^ the acting user (must be the target user)
    -> UTCTime
    -> Maybe Text  -- ^ client IP
    -> Text  -- ^ the current password as typed
    -> Text  -- ^ the new password (plain text; hashed here)
    -> SqlPersistT m (Either Text ())
changeOwnPassword uid now mip oldPw newPw = do
    mu <- get uid
    case mu of
        Nothing -> pure (Left "unknown user")
        Just u -> case AuthModel.userPasswordHash u of
            Nothing -> pure (Left "the login is disabled")
            Just storedHash -> do
                oldOk <- liftIO (Auth.verifyPasswordText oldPw storedHash)
                if not oldOk
                    then pure (Left "the current password is wrong")
                    else if oldPw == newPw
                        then pure (Left "the new password must differ from the current one")
                        else if T.null newPw
                            then pure (Left "the new password must not be empty")
                            else do
                                newHash <- liftIO (Auth.hashPasswordText newPw)
                                update uid
                                    [ AuthModel.UserPasswordHash =. Just newHash
                                    , AuthModel.UserMustChangePassword =. False
                                    ]
                                auditUser (AuditCtx (Just uid) now mip) uid "update" "password changed (self)"
                                pure (Right ())

-- | Delete a user (the admin UI). The seed @system@ user and the acting
-- user's own account cannot be deleted. Every row referencing the user is
-- cleared first: memberships and direct grants go away, audit entries,
-- import batches, runs, parameter sets and revision rows keep their data
-- with the actor set to NULL (the trail survives the user).
deleteUser
    :: MonadIO m
    => AuditCtx
    -> Key AuthModel.User
    -> SqlPersistT m (Either Text ())
deleteUser (AuditCtx actor now mip) uid = do
    assertWrite actor (DbAuth.Target "User" (Just (fromSqlKey uid)) Nothing)
    mu <- get uid
    case mu of
        Nothing -> pure (Left "unknown user")
        Just u
            | AuthModel.userIdent u == "system" ->
                pure (Left "the system user cannot be deleted")
            | actor == Just uid ->
                pure (Left "you cannot delete your own user")
            | otherwise -> do
                clearUserReferences uid
                auditUser (AuditCtx actor now mip) uid "delete" "user deleted"
                delete uid
                pure (Right ())

-- | Clear every reference to a user before the row can be deleted (the
-- foreign keys are enforced). The tables are discovered from the schema
-- instead of being hard-coded, so entities added later are covered too:
-- columns named @user_id@ (the memberships and grants) lose their rows,
-- the actor columns (@actor_id@, @created_by_id@, @imported_by_id@) are
-- set to NULL so the audit trail and the run history survive.
clearUserReferences :: MonadIO m => Key AuthModel.User -> SqlPersistT m ()
clearUserReferences uid = do
    let uidVal = PersistInt64 (fromSqlKey uid)
        quoted t = "\"" <> t <> "\""
    tables <-
        map (\(Single t) -> t)
            <$> rawSql
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                []
    forM_ tables $ \t -> do
        cols <-
            map (\(Single c) -> c)
                <$> rawSql "SELECT name FROM pragma_table_info(?)" [PersistText t]
        forM_ cols $ \c -> case c of
            "user_id" ->
                rawExecute
                    ("DELETE FROM " <> quoted t <> " WHERE " <> quoted c <> " = ?")
                    [uidVal]
            "actor_id" ->
                rawExecute
                    ("UPDATE " <> quoted t <> " SET " <> quoted c <> " = NULL WHERE " <> quoted c <> " = ?")
                    [uidVal]
            "created_by_id" ->
                rawExecute
                    ("UPDATE " <> quoted t <> " SET " <> quoted c <> " = NULL WHERE " <> quoted c <> " = ?")
                    [uidVal]
            "imported_by_id" ->
                rawExecute
                    ("UPDATE " <> quoted t <> " SET " <> quoted c <> " = NULL WHERE " <> quoted c <> " = ?")
                    [uidVal]
            _ -> pure ()

-- ------------------------------------------------------- self-service TOTP

-- | Store a freshly generated Base32 TOTP secret as the user's PENDING
-- secret (the \/account\/totp page): the page shows its QR code and the
-- user must confirm a code ('confirmTotp') before it becomes the active
-- secret. Generating again replaces a previous pending secret. Audited
-- without the secret itself.
setTotpPending
    :: MonadIO m
    => Key AuthModel.User  -- ^ the acting user (the target user)
    -> UTCTime
    -> Maybe Text
    -> Text  -- ^ the new Base32 secret
    -> SqlPersistT m ()
setTotpPending uid now mip secret = do
    update uid [AuthModel.UserTotpPendingSecret =. Just secret]
    auditUser (AuditCtx (Just uid) now mip) uid "update" "TOTP enrollment: new secret generated"

-- | Confirm the pending TOTP secret: the user typed a code generated from
-- it. On success the pending secret becomes the active @totpSecret@ (any
-- previous secret is replaced), the matched step is recorded as the replay
-- guard floor and the pending secret is cleared.
confirmTotp
    :: MonadIO m
    => Key AuthModel.User  -- ^ the acting user (the target user)
    -> UTCTime
    -> Maybe Text
    -> Text  -- ^ the 6-digit code as typed
    -> SqlPersistT m (Either Text ())
confirmTotp uid now mip code = do
    mu <- get uid
    case mu >>= AuthModel.userTotpPendingSecret of
        Nothing -> pure (Left "no TOTP secret waiting for confirmation: generate one first")
        Just pending -> case Auth.totpVerifyStep pending now code of
            Nothing -> pure (Left "the code does not match: check the authenticator app and try again")
            Just step -> do
                update uid
                    [ AuthModel.UserTotpSecret =. Just pending
                    , AuthModel.UserTotpLastStep =. Just (fromIntegral step)
                    , AuthModel.UserTotpPendingSecret =. Nothing
                    ]
                auditUser (AuditCtx (Just uid) now mip) uid "update" "TOTP enabled"
                pure (Right ())

-- | The command-line-only switch of the TOTP requirement ('--totp-exempt'
-- \/ '--totp-require', see app\/Main.hs): exempting also clears the active
-- and pending secrets, requiring re-enrolls the user (they will have to
-- generate and confirm a secret from the web page). Never exposed on the
-- web, by design.
setUserTotpExemption
    :: MonadIO m
    => Maybe AuthModel.UserId  -- ^ acting user (Nothing = CLI)
    -> UTCTime
    -> Key AuthModel.User
    -> Bool  -- ^ exempt = True, required = False
    -> SqlPersistT m ()
setUserTotpExemption actor now uid exempt = do
    mu <- get uid
    forM_ mu $ \u -> do
        update uid
            ([ AuthModel.UserTotpExempt =. exempt ]
                ++ if exempt
                    then
                        [ AuthModel.UserTotpSecret =. Nothing
                        , AuthModel.UserTotpPendingSecret =. Nothing
                        ]
                    else [])
        when (AuthModel.userTotpExempt u /= exempt) $
            auditUser
                (AuditCtx actor now Nothing)
                uid
                "update"
                (if exempt then "TOTP requirement waived (CLI)" else "TOTP required again (CLI)")

-- | Look up a user by login ident (the web login path).
getUserByIdent
    :: MonadIO m => Text -> SqlPersistT m (Maybe (Entity AuthModel.User))
getUserByIdent ident = selectFirst [AuthModel.UserIdent ==. ident] []

-- ------------------------------------------------------- subject links

-- | The owning subjects of a user ('AuthModel.UserSubject' rows).
getUserSubjects
    :: MonadIO m => Key AuthModel.User -> SqlPersistT m [DbAuth.Subject]
getUserSubjects uid = do
    rows <- selectList [AuthModel.UserSubjectUserId ==. uid] []
    pure
        [ DbAuth.Subject (AuthModel.userSubjectSubjectEntity sv) (AuthModel.userSubjectSubjectKey sv)
        | Entity _ sv <- rows
        ]

-- | Idempotently add one owning-subject link (self scope). Audited as a
-- user update.
ensureUserSubject
    :: MonadIO m
    => AuditCtx
    -> Key AuthModel.User
    -> DbAuth.Subject
    -> SqlPersistT m ()
ensureUserSubject (AuditCtx actor now mip) uid subj = do
    assertWrite actor (DbAuth.Target "User" (Just (fromSqlKey uid)) Nothing)
    _ <- ensureUserSubjectRow now uid subj
    auditUser (AuditCtx actor now mip) uid "update" "subject link added"

-- | The idempotent insert of one subject link, without authorization
-- and without an audit entry: the bootstrap primitive used by
-- 'createUser', 'ensureUserSubject' and 'setUserSubjects' (which add the
-- authorization chokepoint and the audit entry). Also the path for
-- batch/bootstrap tools that manage the links outside the audited
-- write path.
ensureUserSubjectRow :: MonadIO m => UTCTime -> Key AuthModel.User -> DbAuth.Subject -> SqlPersistT m ()
ensureUserSubjectRow now uid subj = do
    let ent = DbAuth.subjectEntity subj
        key = DbAuth.subjectKey subj
    m <- selectFirst
        [ AuthModel.UserSubjectUserId ==. uid
        , AuthModel.UserSubjectSubjectEntity ==. ent
        , AuthModel.UserSubjectSubjectKey ==. key
        ]
        []
    case m of
        Just _ -> pure ()
        Nothing ->
            insert_ AuthModel.UserSubject
                { AuthModel.userSubjectUserId = uid
                , AuthModel.userSubjectSubjectEntity = ent
                , AuthModel.userSubjectSubjectKey = key
                , AuthModel.userSubjectCreatedAt = now
                }

-- | Replace the owning subjects of a user (audited).
setUserSubjects
    :: MonadIO m
    => AuditCtx
    -> Key AuthModel.User
    -> [DbAuth.Subject]
    -> SqlPersistT m ()
setUserSubjects (AuditCtx actor now mip) uid subjs = do
    assertWrite actor (DbAuth.Target "User" (Just (fromSqlKey uid)) Nothing)
    deleteWhere [AuthModel.UserSubjectUserId ==. uid]
    mapM_ (ensureUserSubjectRow now uid) subjs
    auditUser
        (AuditCtx actor now mip)
        uid
        "update"
        (T.pack (show (length subjs)) <> " subject link(s) set")

-- | The replay guard of the TOTP second factor: accept the step of a
-- just-verified code only when it is strictly newer than the last accepted
-- one, and record it. Returns 'False' (leaving the stored step untouched)
-- when the code of an already used step was replayed.
acceptTotpStep
    :: MonadIO m
    => Key AuthModel.User
    -> Word64
    -> SqlPersistT m Bool
acceptTotpStep uid step = do
    muser <- get uid
    case muser of
        Nothing -> pure False
        Just u
            | Just lastStep <- AuthModel.userTotpLastStep u
            , step <= fromIntegral lastStep -> pure False
            | otherwise -> do
                update uid [AuthModel.UserTotpLastStep =. Just (fromIntegral step)]
                pure True

-- | Record a successful login in the audit trail (entity "User", action
-- "login"), with the client IP. Credential material is never part of the
-- entry.
auditLogin :: MonadIO m => Maybe AuthModel.UserId -> UTCTime -> Key AuthModel.User -> Text -> SqlPersistT m ()
auditLogin actor now uid ip = do
    muser <- get uid
    let ident = maybe "?" AuthModel.userIdent muser
    insert_ AuthModel.AuditEntry
        { AuthModel.auditEntryEntity = "User"
        , AuthModel.auditEntryRefRowId = fromSqlKey uid
        , AuthModel.auditEntryRefKey = "user:" <> ident <> "#" <> T.pack (show (fromSqlKey uid))
        , AuthModel.auditEntryAction = "login"
        , AuthModel.auditEntryActorId = actor
        , AuthModel.auditEntryAt = now
        , AuthModel.auditEntryNote = Nothing
        , AuthModel.auditEntryBefore = Nothing
        , AuthModel.auditEntryAfter = Nothing
        , AuthModel.auditEntryIp = Just ip
        }

-- | Record a failed login attempt, with the client IP: the ident is the
-- one that was typed, so the entry exists also for idents that do not
-- exist (the message does not reveal that). No user row is touched.
auditLoginFailed :: MonadIO m => UTCTime -> Text -> Text -> SqlPersistT m ()
auditLoginFailed now ident ip =
    insert_ AuthModel.AuditEntry
        { AuthModel.auditEntryEntity = "User"
        , AuthModel.auditEntryRefRowId = 0
        , AuthModel.auditEntryRefKey = "user:" <> ident <> "#"
        , AuthModel.auditEntryAction = "login-failed"
        , AuthModel.auditEntryActorId = Nothing
        , AuthModel.auditEntryAt = now
        , AuthModel.auditEntryNote = Nothing
        , AuthModel.auditEntryBefore = Nothing
        , AuthModel.auditEntryAfter = Nothing
        , AuthModel.auditEntryIp = Just ip
        }
