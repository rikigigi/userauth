{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE QuasiQuotes #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}
-- | The shared login/logout pages, parameterized over the
-- 'UserAdminSite' typeclass like every other page of this library: an
-- application provides its login/logout/home/account routes, its nav
-- chrome ('uaLayout') and its login throttle state ('uaThrottle'); the
-- session write uses the lib-owned \"_uid\" key ('sessionUserKey'), so a
-- session cookie is portable across the apps of the workspace.
--
-- Session-based login with the TOTP second factor (see \"Auth\").
--
-- One form covers both cases: the one-time code field is required exactly
-- when the user has a TOTP secret. Every failure answers with the same
-- message (\"Invalid credentials\"), so the login trail never reveals which
-- idents exist.
--
-- Audit and throttling:
--
--   * successful logins are audited with the client IP
--     (\"Db.Users.auditLogin\"); failed attempts with the typed ident and
--     IP (\"Db.Users.auditLoginFailed\") so attacks are visible in the
--     trail;
--
--   * the ident is throttled after repeated failures (\"Auth\"): while
--     locked, the page says so and for how many minutes more (the throttle
--     is keyed by the typed ident also when it does not exist, so the
--     message does not reveal which idents are real);
--
--   * a TOTP code is accepted only once: the matched step is stored on the
--     user row, and an older-or-equal step is a replay
--     (\"Db.Users.acceptTotpStep\") - a replayed code gets its own message
--     ('totpReplayMessage'), because only the password holder can reach
--     that branch.
--
-- The behavior is the unified (richer) variant of the two apps: the
-- lockout countdown message, the redirect to the account page when the
-- account still needs its setup ('needsSetup': must-change-password or a
-- missing TOTP secret), and the distinct TOTP-replay message.
module Userauth.Web.Auth
    ( uaGetLoginR
    , uaPostLoginR
    , uaPostLogoutR
    , uaLoginForm
    , uaLoginPage
    , uaSessionUser
    , lockoutMessage
    , totpReplayMessage
    , needsSetup
    , readSessionUserId
    ) where

import Data.Int (Int64)
import Data.IORef (IORef, atomicModifyIORef', readIORef)
import Data.Map.Strict (Map)
import qualified Data.Map.Strict as Map
import Data.Maybe (fromMaybe, isJust)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Time.Clock (NominalDiffTime, UTCTime, getCurrentTime)
import Database.Persist (Entity (..), Key, get)
import Database.Persist.Sql (fromSqlKey, toSqlKey)
import Yesod.Core
    ( HandlerFor
    , Html
    , RenderMessage
    , WidgetFor
    , clearSession
    , getYesod
    , liftIO
    , lookupSession
    , redirect
    , setMessage
    , setSession
    , toHtml
    , whamlet
    )
import Yesod.Form
    ( Enctype
    , FormMessage
    , FormResult (..)
    , MForm
    , aopt
    , areq
    , generateFormPost
    , passwordField
    , renderDivs
    , runFormPost
    , textField
    )
import Yesod.Persist (runDB)

import qualified Auth
import qualified AuthModel
import qualified Db.Users
import Userauth.Web.Context (sessionUserKey)
import Userauth.Web.Site (UserAdminSite (..))

data LoginForm = LoginForm
    { lfIdent :: Text
    , lfPassword :: Text
    , lfCode :: Maybe Text
    }

-- | The one login form of every app: the field order fixes the rendered
-- field names (f1 ident, f2 password, f3 one-time code), so the apps' web
-- tests keep passing unchanged. The 'RenderMessage' constraint is the
-- app's own @instance RenderMessage site FormMessage@ (every Yesod app
-- that renders yesod-form fields has one).
uaLoginForm
    :: RenderMessage site FormMessage
    => Html -> MForm (HandlerFor site) (FormResult LoginForm, WidgetFor site ())
uaLoginForm =
    renderDivs $
        LoginForm
            <$> areq textField "User" Nothing
            <*> areq passwordField "Password" Nothing
            -- optional: only the users with a TOTP secret have to fill it
            <*> aopt textField "One-time code (only if enabled)" Nothing

-- | The login page, in the app's own nav chrome.
uaLoginPage :: UserAdminSite site => WidgetFor site () -> Enctype -> HandlerFor site Html
uaLoginPage widget enctype =
    uaLayout
        [whamlet|
            <h1 .page-title>Login
            <form method=post action=@{uaLoginRoute} enctype=#{enctype}>
                ^{widget}
                <button .btn .btn-sm .btn-primary>Login
            <p .text-muted>
                The one-time code changes every 30 seconds and each code can
                be used only once, never again. After too many failed
                attempts the login is blocked for 15 minutes.
        |]

-- | The logged-in user of the current session, if any: the \"_uid\"
-- session value (the SQL row id, see 'readSessionUserId') must still name
-- an existing user row - an unknown or deleted user is treated as logged
-- out, not as an error.
uaSessionUser :: UserAdminSite site => HandlerFor site (Maybe (Key AuthModel.User))
uaSessionUser = do
    mKey <- lookupSession sessionUserKey
    case mKey >>= readSessionUserId of
        Nothing -> pure Nothing
        Just uid -> do
            let key = toSqlKey uid :: Key AuthModel.User
            muser <- runDB (get key)
            pure (key <$ muser)

-- | The login page (or the home page when already logged in).
uaGetLoginR :: forall site. (UserAdminSite site, RenderMessage site FormMessage) => HandlerFor site Html
uaGetLoginR = do
    mUser <- uaSessionUser
    case mUser of
        Just _ -> redirect (uaHomeRoute @site)
        Nothing -> do
            (widget, enctype) <- generateFormPost uaLoginForm
            uaLoginPage widget enctype

-- | Verify the credentials (password + TOTP when enabled, see
-- \"Auth.checkLogin\" and \"Db.Users.acceptTotpStep\"), audit the attempt
-- with the client IP and put the user key in the session ('sessionUserKey').
uaPostLoginR :: forall site. (UserAdminSite site, RenderMessage site FormMessage) => HandlerFor site Html
uaPostLoginR = do
    app <- getYesod
    ((result, widget), enctype) <- runFormPost uaLoginForm
    case result of
        FormSuccess lf -> do
            let ident = lfIdent lf
                pw = lfPassword lf
                code = fromMaybe "" (lfCode lf)
            now <- liftIO getCurrentTime
            ip <- uaClientIp
            -- the throttle: while locked, say so and for how long
            mlock <- liftIO (lockedFor (uaThrottle app) ident now)
            case mlock of
                Just remaining -> do
                    setMessage (toHtml (lockoutMessage remaining))
                    uaLoginPage widget enctype
                Nothing -> do
                    mlogged <- runDB $ do
                        muser <- Db.Users.getUserByIdent ident
                        case muser of
                            Nothing -> pure Nothing
                            Just (Entity uid u) -> do
                                login <- Auth.checkLogin
                                    (AuthModel.userPasswordHash u)
                                    (AuthModel.userTotpSecret u)
                                    pw
                                    code
                                    now
                                case login of
                                    Auth.LoginRejected -> pure Nothing
                                    Auth.LoginOk -> do
                                        Db.Users.auditLogin (Just uid) now uid ip
                                        pure (Just (uid, needsSetup u, False))
                                    Auth.LoginOkTotp step -> do
                                        -- a code of an already used (or
                                        -- older) step is a replay: the
                                        -- password was right, the code was
                                        -- valid but burned
                                        accepted <- Db.Users.acceptTotpStep uid step
                                        if not accepted
                                            then pure (Just (uid, needsSetup u, True))
                                            else do
                                                Db.Users.auditLogin (Just uid) now uid ip
                                                pure (Just (uid, needsSetup u, False))
                    case mlogged of
                        Just (uid, setup, False) -> do
                            liftIO (resetThrottle (uaThrottle app) ident)
                            setSession sessionUserKey (T.pack (show (fromSqlKey uid)))
                            setMessage "Welcome"
                            -- the account still needs its setup
                            -- (password change / TOTP enrollment): the
                            -- user lands on the account page, everything
                            -- else is blocked until then (the app's
                            -- route-level gate)
                            redirect (if setup then uaAccountRoute @site else uaHomeRoute @site)
                        Just (_, _, True) -> do
                            liftIO (recordThrottleFailure (uaThrottle app) ident)
                            runDB (Db.Users.auditLoginFailed now ident ip)
                            setMessage (toHtml totpReplayMessage)
                            uaLoginPage widget enctype
                        Nothing -> do
                            liftIO (recordThrottleFailure (uaThrottle app) ident)
                            runDB (Db.Users.auditLoginFailed now ident ip)
                            setMessage "Invalid credentials"
                            uaLoginPage widget enctype
        _ -> do
            setMessage "Invalid form"
            uaLoginPage widget enctype

-- | End the session.
uaPostLogoutR :: forall site. UserAdminSite site => HandlerFor site Html
uaPostLogoutR = do
    clearSession
    setMessage "Logged out"
    redirect (uaLoginRoute @site)

-- throttle state helpers ------------------------------------------------

-- | Is this ident locked out at this time, and for how much longer?
-- (Pure policy in \"Auth\".)
lockedFor :: IORef (Map Text Auth.ThrottleState) -> Text -> UTCTime -> IO (Maybe NominalDiffTime)
lockedFor throttle ident now = do
    m <- readIORef throttle
    pure (maybe Nothing (Auth.throttleLockedFor now) (Map.lookup ident m))

-- | Record one more failed attempt of this ident.
recordThrottleFailure :: IORef (Map Text Auth.ThrottleState) -> Text -> IO ()
recordThrottleFailure throttle ident = do
    now <- getCurrentTime
    atomicModifyIORef' throttle $ \m ->
        let ts = case Map.lookup ident m of
                Nothing -> Auth.ThrottleState 1 now
                Just prev -> Auth.throttleRecordFailure now prev
        in (Map.insert ident ts m, ())

-- | A successful login clears the ident's failure counter.
resetThrottle :: IORef (Map Text Auth.ThrottleState) -> Text -> IO ()
resetThrottle throttle ident =
    atomicModifyIORef' throttle $ \m -> (Map.delete ident m, ())

-- pure login logic --------------------------------------------------------

-- | The lockout notice shown on the login page: the remaining minutes,
-- rounded up. The throttle is keyed by the typed ident also when it does
-- not exist, so this message does not reveal which idents are real.
lockoutMessage :: NominalDiffTime -> Text
lockoutMessage remaining =
    "Too many failed login attempts: this login is blocked for another "
        <> T.pack (show (max 1 (ceiling (remaining / 60) :: Integer)))
        <> " minute(s). Wait, then try again with a fresh code."

-- | The message of a replayed one-time code: the password was right, the
-- code was valid but already burned ('Db.Users.acceptTotpStep' rejected
-- the step), so only the password holder can see this.
totpReplayMessage :: Text
totpReplayMessage =
    "This one-time code was already used: each code works only once, never again. Wait for the next code in your authenticator app."

-- | Whether the account still needs its setup (password change / TOTP
-- enrollment): the user lands on the account page after the login,
-- everything else is blocked until then (the app's route-level gate).
needsSetup :: AuthModel.User -> Bool
needsSetup u =
    AuthModel.userMustChangePassword u
        || ( not (isJust (AuthModel.userTotpSecret u))
                && not (AuthModel.userTotpExempt u)
           )

-- | The \"_uid\" session value: the SQL row id of the logged-in user as
-- decimal text. Malformed values are not a session.
readSessionUserId :: Text -> Maybe Int64
readSessionUserId t = case reads (T.unpack t) of
    [(v, "")] -> Just v
    _ -> Nothing
