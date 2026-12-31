{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE FlexibleContexts #-}
-- | The shared grant form of the user-admin pages, shared with the role
-- pages: one permission row (entity, scope, row key, read, write). The entity options are NOT hardcoded here: they come
-- from the application's auth registry through the 'uaAuthRegistry'
-- accessor of 'UserAdminSite', prefixed by the \"*\"
-- wildcard. The scope parsing ('grantScopeOf') is pure and unit-tested in
-- "WebUserDetailSpec"; the form field order (f1 entity, f2 scope, f3 row
-- key, f4 read, f5 write) is the one the apps' grant forms always had.
module Userauth.Web.Grants
    ( -- * the form
      GrantForm (..)
    , grantFormW
      -- * the entity options (from the app's registry)
    , grantEntityOptions
    , uaGrantEntityOptions
      -- * the scope parsing (pure)
    , grantScopeOf
    ) where

import Data.Text (Text)
import Text.Shakespeare.I18N (RenderMessage)
import Yesod.Core (HandlerFor, Html, WidgetFor, getYesod)
import Yesod.Form
    ( FormMessage
    , FormResult
    , MForm
    , aopt
    , areq
    , checkBoxField
    , intField
    , renderDivs
    , selectFieldList
    )

import qualified DbAuth
import Userauth.Web.Site (UserAdminSite (..))

-- | The grant form shared by the user and role pages: one permission row.
data GrantForm = GrantForm
    { gfEntity :: Text
    , gfScope :: Text
    , gfRowKey :: Maybe Int
    , gfRead :: Bool
    , gfWrite :: Bool
    }

-- | The entity options of the grant form: the wildcard plus every entity
-- name of the given registry. Pure - the registry is the application's
-- own, so no app-specific entity list is hardcoded in this library.
grantEntityOptions :: DbAuth.AuthRegistry -> [(Text, Text)]
grantEntityOptions registry =
    ("*", "every entity") : [(e, e) | e <- DbAuth.registryKnownEntities registry]

-- | The entity options of the shared grant forms, resolved from the
-- app's 'uaAuthRegistry'.
uaGrantEntityOptions :: UserAdminSite site => HandlerFor site [(Text, Text)]
uaGrantEntityOptions = grantEntityOptions . uaAuthRegistry <$> getYesod

-- | The scope options of the grant form.
scopeOptions :: [(Text, Text)]
scopeOptions = [("table", "table"), ("row", "row"), ("self", "self")]

-- | The grant form widget (site-polymorphic), parameterized over the
-- entity options ('uaGrantEntityOptions').
grantFormW
    :: RenderMessage site FormMessage
    => [(Text, Text)]
    -> Html
    -> MForm (HandlerFor site) (FormResult GrantForm, WidgetFor site ())
grantFormW entOpts = renderDivs $
    GrantForm
        <$> areq (selectFieldList entOpts) "Entity" Nothing
        <*> areq (selectFieldList scopeOptions) "Scope" (Just "table")
        <*> aopt intField "Row key (only for scope row)" Nothing
        <*> areq checkBoxField "Read" (Just False)
        <*> areq checkBoxField "Write" (Just False)

-- | The common validation of the grant form: a parsed scope (the row
-- scope needs its key) or a user-facing error. Pure.
grantScopeOf :: GrantForm -> Either Text DbAuth.Scope
grantScopeOf gf = case DbAuth.parseScope (gfScope gf) (fromIntegral <$> gfRowKey gf) of
    Just s -> Right s
    Nothing -> Left "the row scope needs a row key"
