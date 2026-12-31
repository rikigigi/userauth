{-# LANGUAGE OverloadedStrings #-}
-- | The account self-service pages of "Userauth.Web.Account": the pure
-- 'HtmlUrl' cores of the three pages (the \/account status,
-- the \/account\/password form shell, the \/account\/totp enrollment) are
-- rendered here with a dummy URL renderer, so the markup contract -
-- the conditional banners, the links, the QR block, the CSRF inputs and
-- the form actions - is pinned without a running site.
module WebAccountSpec (spec) where

import Data.Text (Text)
import Test.Hspec
import Text.Blaze.Html (preEscapedString)
import Text.Blaze.Html.Renderer.String (renderHtml)
import Yesod.Core (HtmlUrl)
import Yesod.Form (Enctype (..))

import Userauth.Web.Account

-- | Render an 'HtmlUrl' with every URL rendered as \"\/<the url value>\".
renderHU :: HtmlUrl Text -> String
renderHU h = renderHtml (h (\u _ -> "/" <> u))

passwordUrl, totpUrl, postUrl :: Text
passwordUrl = "account/password"
totpUrl = "account/totp"
postUrl = "account/password"

accountView0 :: AccountView
accountView0 = AccountView
    { avIdent = "alice"
    , avDisplayName = "Alice A"
    , avCreatedAt = "2026-01-01 00:00:00 UTC"
    , avMustChangePassword = False
    , avTotpEnabled = False
    , avTotpExempt = False
    }

totpView0 :: TotpView
totpView0 = TotpView
    { tvIdent = "alice"
    , tvEnabled = False
    , tvExempt = False
    , tvPending = Nothing
    , tvUri = Nothing
    , tvQr = Nothing
    , tvCsrf = Just "tok123"
    }

spec :: Spec
spec = describe "the account self-service pages (Userauth.Web.Account)" $ do
    describe "accountPageH (the /account status page)" $ do
        it "shows the identity, the creation time and the links to the password and TOTP pages" $ do
            let html = renderHU (accountPageH passwordUrl totpUrl accountView0)
            html `shouldContain` "Your account"
            html `shouldContain` "alice"
            html `shouldContain` "Alice A"
            html `shouldContain` "created 2026-01-01 00:00:00 UTC"
            html `shouldContain` "/account/password"
            html `shouldContain` "/account/totp"
        it "warns when the password must be changed (admin-chosen one)" $ do
            let html = renderHU (accountPageH passwordUrl totpUrl accountView0 {avMustChangePassword = True})
            html `shouldContain` "must change your password"
            html `shouldContain` "Change pending:"
        it "demands a TOTP secret when none is enrolled and the user is not exempt" $ do
            let html = renderHU (accountPageH passwordUrl totpUrl accountView0)
            html `shouldContain` "must enroll a TOTP secret"
        it "shows TOTP as enabled when a secret is active" $ do
            let html = renderHU (accountPageH passwordUrl totpUrl accountView0 {avTotpEnabled = True})
            html `shouldContain` "TOTP is enabled"
            html `shouldNotContain` "must enroll"
        it "offers the optional enrollment when the user is exempt" $ do
            let html = renderHU (accountPageH passwordUrl totpUrl accountView0 {avTotpExempt = True})
            html `shouldContain` "exempt from the"
            html `shouldContain` "TOTP setup"
            html `shouldNotContain` "must enroll"
    describe "totpPageH (the /account/totp enrollment page)" $ do
        it "without a pending secret only offers to generate one, carrying the CSRF token" $ do
            let html = renderHU (totpPageH "account" totpUrl totpView0)
            html `shouldContain` "TOTP second factor"
            html `shouldContain` "Back to your account"
            html `shouldContain` "Generate a new secret"
            html `shouldNotContain` "Generate a different secret"
            html `shouldNotContain` "Confirm code"
            html `shouldNotContain` "<svg"
            html `shouldContain` "<input type=\"hidden\" name=\"_token\" value=\"tok123\">"
            html `shouldContain` "action=\"/account/totp\""
        it "renders no CSRF input when the request has no token" $ do
            let html = renderHU (totpPageH "account" totpUrl totpView0 {tvCsrf = Nothing})
            html `shouldNotContain` "_token"
        it "with a pending secret shows the QR code, the secret, the URI and the confirm form" $ do
            let v = totpView0
                    { tvPending = Just "JBSWY3DPEHPK3PXP"
                    , tvUri = Just "otpauth://totp/userauth:alice?secret=JBSWY3DPEHPK3PXP&issuer=userauth"
                    , tvQr = Just "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"
                    }
                html = renderHU (totpPageH "account" totpUrl v)
            html `shouldContain` "<div class=\"qr\"><svg xmlns=\"http://www.w3.org/2000/svg\"></svg></div>"
            html `shouldContain` "<code>JBSWY3DPEHPK3PXP</code>"
            html `shouldContain` "otpauth://totp/userauth:alice?secret=JBSWY3DPEHPK3PXP"
            html `shouldContain` "Confirm code"
            html `shouldContain` "f-code"
            html `shouldContain` "name=\"confirm\""
            html `shouldContain` "Generate a different secret"
        it "explains that an active secret is replaced by a new one" $ do
            let html = renderHU (totpPageH "account" totpUrl totpView0 {tvEnabled = True})
            html `shouldContain` "TOTP is currently enabled"
        it "mentions the exemption" $ do
            let html = renderHU (totpPageH "account" totpUrl totpView0 {tvExempt = True})
            html `shouldContain` "you are exempt"
    describe "passwordChangePageH (the /account/password form shell)" $ do
        it "posts to the password route with the urlencoded enctype and embeds the form unescaped" $ do
            let html = renderHU (passwordChangePageH "account" postUrl UrlEncoded "" (\_ -> preEscapedString "<div>FORMFIELDS</div>"))
            html `shouldContain` "Change your password"
            html `shouldContain` "Back to your account"
            html `shouldContain` "<form method=\"post\" action=\"/account/password\" enctype=\"application/x-www-form-urlencoded\">"
            html `shouldContain` "<div>FORMFIELDS</div>"
            html `shouldContain` "Change password"
        it "shows the error message only when non-empty" $ do
            let withErr = renderHU (passwordChangePageH "account" postUrl UrlEncoded "the current password is wrong" (\_ -> ""))
                without = renderHU (passwordChangePageH "account" postUrl UrlEncoded "" (\_ -> ""))
            withErr `shouldContain` "<p class=\"alert alert-warning\">the current password is wrong</p>"
            without `shouldNotContain` "message"
