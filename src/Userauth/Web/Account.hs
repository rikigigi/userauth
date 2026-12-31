{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE QuasiQuotes #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE FlexibleContexts #-}
-- | The self-service account pages of the logged-in user, shared by every
-- host app: the account status (\/account), the own password
-- change (\/account\/password) and the TOTP enrollment (\/account\/totp),
-- parameterized over 'UserAdminSite' like the other "Userauth.Web.*"
-- pages. The pages render through 'uaLayout' and the audited writes
-- ('Db.Users.changeOwnPassword', 'setTotpPending', 'confirmTotp') run with
-- the actor, IP and time of 'uaRequestContext'.
--
-- These pages are reachable by every logged-in user (also while the
-- account setup is pending - the forced-setup gate itself stays in each
-- app's Foundation, it is app-specific). Every write here targets the
-- acting user itself: proving knowledge of the current password
-- authorizes the password change, and the TOTP secret only becomes active
-- after the user confirms a code generated from it.
--
-- The markup lives in the pure 'HtmlUrl' cores ('accountPageH',
-- 'passwordChangePageH', 'totpPageH') so it is unit-testable without a
-- running site; the handlers are thin lifts over them.
module Userauth.Web.Account
    ( -- * the handlers (one per route method of the shared pages)
      uaGetAccountR
    , uaGetAccountPasswordR
    , uaPostAccountPasswordR
    , uaGetAccountTotpR
    , uaPostAccountTotpR
      -- * the pure markup cores (unit-tested)
    , AccountView (..)
    , accountView
    , accountPageH
    , TotpView (..)
    , totpPageH
    , passwordChangePageH
    ) where

import Data.Maybe (isJust)
import Data.Text (Text)
import qualified Data.Text as T
import qualified Database.Persist
import Yesod.Core
    ( HandlerFor
    , Html
    , HtmlUrl
    , PageContent (..)
    , Route
    , WidgetFor
    , defaultCsrfParamName
    , getRequest
    , getUrlRenderParams
    , getYesod
    , hamlet
    , liftIO
    , lookupPostParams
    , notFound
    , preEscapedToMarkup
    , redirect
    , RenderMessage
    , reqToken
    , setMessage
    , toHtml
    , toWidget
    , widgetToPageContent
    )
import Yesod.Form
    ( Enctype
    , FormMessage
    , FormResult (..)
    , MForm
    , areq
    , generateFormPost
    , passwordField
    , renderDivs
    , runFormPost
    )
import Yesod.Persist (runDB)

import qualified Auth
import qualified AuthModel
import qualified Db.Users
import qualified DbAuth
import Web.Context (RequestContext (..), ctxUserId)
import Userauth.Web.Format (tshow)
import Userauth.Web.Site (UserAdminSite (..))

-- | The user row of the acting user (its own account page).
ownUser :: UserAdminSite site => DbAuth.Actor -> HandlerFor site (Maybe AuthModel.User)
ownUser actor = runDB (Database.Persist.get (DbAuth.actorUserId actor))

-- ------------------------------------------------------------- the pages

-- | The view of the acting user's own account row for 'accountPageH'.
data AccountView = AccountView
    { avIdent :: Text
    , avDisplayName :: Text
    , avCreatedAt :: Text  -- ^ preformatted with 'tshow'
    , avMustChangePassword :: Bool
    , avTotpEnabled :: Bool
    , avTotpExempt :: Bool
    }

-- | Project the user row onto the account-page view.
accountView :: AuthModel.User -> AccountView
accountView u = AccountView
    { avIdent = AuthModel.userIdent u
    , avDisplayName = AuthModel.userDisplayName u
    , avCreatedAt = tshow (AuthModel.userCreatedAt u)
    , avMustChangePassword = AuthModel.userMustChangePassword u
    , avTotpEnabled = isJust (AuthModel.userTotpSecret u)
    , avTotpExempt = AuthModel.userTotpExempt u
    }

-- | The pure markup of the account status page: what is set up and what
-- is still missing. The two URLs are the password-change and the TOTP
-- pages of the app.
accountPageH :: url -> url -> AccountView -> HtmlUrl url
accountPageH pwUrl totpUrl av =
    [hamlet|
        <h1 .page-title>Your account
        <p>
            #{avIdent av}
            · #{avDisplayName av}
            · created #{avCreatedAt av}
        $if avMustChangePassword av
            <p .alert .alert-warning>
                You must change your password before you can
                use anything else (the current one was chosen
                by somebody else).
        <h2 .section-title>Password
        <p>
            $if avMustChangePassword av
                Change pending:
            $else
                Changed on your own page:
            <a href=@{pwUrl}>change your password
        <h2 .section-title>TOTP second factor
        $if avTotpEnabled av
            <p>TOTP is enabled (a 6-digit code is asked at every login).
        $else
            $if avTotpExempt av
                <p>
                    TOTP is off and you are exempt from the
                    requirement. You can still enroll one:
                    <a href=@{totpUrl}>TOTP setup
            $else
                <p .alert .alert-warning>
                    You must enroll a TOTP secret before you
                    can use anything else:
                    <a href=@{totpUrl}>TOTP setup
        <p .text-muted>
            The TOTP requirement can only be waived from the
            command line, never from the web.
    |]

-- | The pure markup of the password-change page shell: the back link, the
-- optional error message and the form around the (not yet rendered) form
-- widget. The two URLs are the account page (back link) and the
-- password-change POST target; the form body is an 'HtmlUrl' of the same
-- URL type, embedded unescaped like a widget.
passwordChangePageH :: url -> url -> Enctype -> Text -> HtmlUrl url -> HtmlUrl url
passwordChangePageH accountUrl postUrl enctype err formHtml =
    [hamlet|
        <h1 .page-title>Change your password
        <p><a href=@{accountUrl}>Back to your account</a>
        $if not (T.null err)
            <p .alert .alert-warning>#{err}
        <form method=post action=@{postUrl} enctype=#{enctype}>
            ^{formHtml}
            <button .btn .btn-sm .btn-primary>Change password
    |]

-- | The view of the acting user's TOTP state for 'totpPageH'.
data TotpView = TotpView
    { tvIdent :: Text
    , tvEnabled :: Bool  -- ^ an active secret exists
    , tvExempt :: Bool
    , tvPending :: Maybe Text  -- ^ the Base32 pending secret
    , tvUri :: Maybe Text  -- ^ its otpauth:\/\/ URI
    , tvQr :: Maybe Text  -- ^ its QR code as inline SVG markup
    , tvCsrf :: Maybe Text  -- ^ the CSRF token of the request (raw forms)
    }

-- | The pure markup of the TOTP setup page: the current state, the pending
-- secret with its QR code (when one was generated) and the two actions -
-- generate a new secret, confirm the code of the pending one. The two
-- URLs are the account page (back link) and the TOTP POST target.
totpPageH :: url -> url -> TotpView -> HtmlUrl url
totpPageH accountUrl totpUrl tv =
    [hamlet|
        <h1 .page-title>TOTP second factor
        <p><a href=@{accountUrl}>Back to your account</a>
        <p .text-muted>
            At login each code works only once, never again, and
            changes every 30 seconds; after too many failed
            attempts the login is blocked for 15 minutes.
        <p>
            $if tvEnabled tv
                TOTP is currently enabled. Generating and
                confirming a new secret replaces it.
            $elseif tvExempt tv
                TOTP is off; you are exempt from the
                requirement (enrolling is optional).
            $else
                TOTP is off: you must enroll a secret before
                you can use anything else.
        $maybe pending <- tvPending tv
            <h2 .section-title>Scan this QR code
            $maybe uri <- tvUri tv
                $maybe qr <- tvQr tv
                    <div .qr>#{preEscapedToMarkup qr}
                <p .text-muted>
                    Or enter this secret manually in your
                    authenticator app:
                    <code>#{pending}</code>
                    <br>
                    otpauth URI: <code>#{uri}</code>
            <h2 .section-title>Confirm
            <p .text-muted>
                Type the 6-digit code the app shows for
                #{tvIdent tv} to activate the secret.
            <form method=post action=@{totpUrl}>
                $maybe tok <- tvCsrf tv
                    <input type=hidden name=#{defaultCsrfParamName} value=#{tok}>
                <p><input type=text name=f-code inputmode=numeric autocomplete=one-time-code placeholder="6-digit code">
                <button .btn .btn-sm .btn-primary name=confirm value=1>Confirm code
        <form method=post action=@{totpUrl}>
            $maybe tok <- tvCsrf tv
                <input type=hidden name=#{defaultCsrfParamName} value=#{tok}>
            <p>
                <button .btn .btn-sm .btn-primary name=generate value=1>
                    $maybe _ <- tvPending tv
                        Generate a different secret (replaces the one above)
                    $nothing
                        Generate a new secret
    |]

-- ------------------------------------------------------------- handlers

-- | The account status page: what is set up and what is still missing.
--
-- SECURITY: 'uaRequestContext' requires the logged-in actor (redirect to
-- the login page when anonymous). Users can only see their own account.
uaGetAccountR :: forall site. UserAdminSite site => HandlerFor site Html
uaGetAccountR = do
    ctx <- uaRequestContext
    mu <- ownUser (ctxActor ctx)
    case mu of
        Nothing -> notFound
        Just u -> do
            render <- getUrlRenderParams
            uaLayout $
                toWidget (accountPageH uaAccountPasswordRoute uaAccountTotpRoute (accountView u) render)

-- --------------------------------------------------- own password change

-- | The self-service password form: the current password (the proof of
-- identity), the new one twice.
data ChangePwForm = ChangePwForm
    { cpfOld :: Text  -- ^ the current password (the proof of identity)
    , cpfNew1 :: Text  -- ^ the new password
    , cpfNew2 :: Text  -- ^ the new password, repeated
    }
  deriving (Show)

changePwForm
    :: RenderMessage site FormMessage
    => Html
    -> MForm (HandlerFor site) (FormResult ChangePwForm, WidgetFor site ())
changePwForm = renderDivs $
    ChangePwForm
        <$> areq passwordField "Current password" Nothing
        <*> areq passwordField "New password" Nothing
        <*> areq passwordField "Confirm new password" Nothing

-- | Render the password-change page shell around a form widget.
passwordChangePage
    :: UserAdminSite site
    => WidgetFor site ()
    -> Enctype
    -> Text
    -> HandlerFor site Html
passwordChangePage widget enctype err = do
    render <- getUrlRenderParams
    formHtml <- pageBody <$> widgetToPageContent widget
    uaLayout $
        toWidget (passwordChangePageH uaAccountRoute uaAccountPasswordRoute enctype err formHtml render)

-- | The password change form (GET).
uaGetAccountPasswordR :: forall site. (UserAdminSite site, RenderMessage site FormMessage) => HandlerFor site Html
uaGetAccountPasswordR = do
    _ <- uaRequestContext
    (widget, enctype) <- generateFormPost changePwForm
    passwordChangePage widget enctype ""

-- | The password change form submission (POST).
--
-- SECURITY: 'uaRequestContext' requires the actor.
-- 'Db.Users.changeOwnPassword' verifies the old password and audits the
-- change with actor, IP, and time from the context.
uaPostAccountPasswordR :: forall site. (UserAdminSite site, RenderMessage site FormMessage) => HandlerFor site Html
uaPostAccountPasswordR = do
    ctx <- uaRequestContext
    ((result, widget), enctype) <- runFormPost changePwForm
    case result of
        FormSuccess (ChangePwForm old pw1 pw2)
            | pw1 /= pw2 -> passwordChangePage widget enctype "The two new passwords do not match"
            | otherwise -> do
                changed <-
                    runDB (Db.Users.changeOwnPassword (ctxUserId ctx) (ctxNow ctx) (Just (ctxIp ctx)) old pw1)
                case changed of
                    Left err -> passwordChangePage widget enctype err
                    Right () -> do
                        setMessage "Password changed"
                        redirect (uaAccountRoute :: Route site)
        _ -> passwordChangePage widget enctype "Type the current password and the new one twice"

-- ------------------------------------------------------ TOTP enrollment

-- | The TOTP setup page (GET): the current state, the pending secret with
-- its QR code (when one was generated) and the two actions.
--
-- SECURITY: 'uaRequestContext' requires the actor. Users can only manage
-- their own TOTP.
uaGetAccountTotpR :: forall site. UserAdminSite site => HandlerFor site Html
uaGetAccountTotpR = do
    ctx <- uaRequestContext
    app <- getYesod
    mu <- ownUser (ctxActor ctx)
    case mu of
        Nothing -> notFound
        Just u -> do
            let ident = AuthModel.userIdent u
                mpending = AuthModel.userTotpPendingSecret u
                -- the otpauth URI is labeled with the app's own issuer
                -- ('uaTotpIssuer')
                muri = Auth.otpauthUriWithIssuer (uaTotpIssuer app) ident <$> mpending
                mqr = Auth.qrSvg =<< muri
            mtok <- reqToken <$> getRequest
            render <- getUrlRenderParams
            uaLayout $
                toWidget (totpPageH uaAccountRoute uaAccountTotpRoute TotpView
                    { tvIdent = ident
                    , tvEnabled = isJust (AuthModel.userTotpSecret u)
                    , tvExempt = AuthModel.userTotpExempt u
                    , tvPending = mpending
                    , tvUri = muri
                    , tvQr = mqr
                    , tvCsrf = mtok
                    } render)

-- | The TOTP enrollment submission (POST): generate a fresh pending
-- secret, or confirm the code of the pending one.
--
-- SECURITY: 'uaRequestContext' requires the actor. 'Db.Users.setTotpPending'
-- and 'confirmTotp' audit the change with actor, IP, and time from the
-- context.
uaPostAccountTotpR :: forall site. UserAdminSite site => HandlerFor site Html
uaPostAccountTotpR = do
    ctx <- uaRequestContext
    gen <- lookupPostParams "generate"
    conf <- lookupPostParams "confirm"
    if not (null gen)
        then do
            secret <- Auth.base32Encode <$> liftIO Auth.newTotpSecret
            runDB (Db.Users.setTotpPending (ctxUserId ctx) (ctxNow ctx) (Just (ctxIp ctx)) secret)
            setMessage "New secret generated: scan the QR code and confirm a code"
            redirect (uaAccountTotpRoute :: Route site)
        else if not (null conf)
            then do
                code <- T.concat <$> lookupPostParams "f-code"
                confirmed <-
                    runDB (Db.Users.confirmTotp (ctxUserId ctx) (ctxNow ctx) (Just (ctxIp ctx)) code)
                case confirmed of
                    Left err -> do
                        setMessage (toHtml err)
                        redirect (uaAccountTotpRoute :: Route site)
                    Right () -> do
                        setMessage "TOTP enabled"
                        redirect (uaAccountRoute :: Route site)
            else do
                setMessage "Invalid form"
                redirect (uaAccountTotpRoute :: Route site)
