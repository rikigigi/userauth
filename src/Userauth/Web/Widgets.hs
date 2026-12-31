{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE QuasiQuotes #-}
-- | The shared form widgets of the user-admin pages: the
-- from/to date-range inputs with their quick-preset selects, moved out
-- of the applications into this library, plus the 'FieldSettings' every
-- ctrl-click multi-select of the shared pages uses ('multiSelectSettings').
-- The markup lives in the pure 'Html' cores ('presetSelectH',
-- 'dateRangeInputsH') so it is unit testable without a running site; the
-- widget versions are thin 'toWidget' lifts, polymorphic over the Yesod
-- site type.
--
-- The preset options are passed in as @(param value, concrete
-- yyyy-mm-dd date, label)@ triples, resolved by the application against
-- today and its own preset vocabulary - the library stays free of any
-- app-specific preset enum.
module Userauth.Web.Widgets
    ( presetSelectH
    , dateRangeInputsH
    , presetSelectW
    , dateRangeInputs
    , multiSelectSettings
    , multiSelectRows
    , csrfTokenInputW
    , PageCtx (..)
    , csrfHidden
    , uaPageCtx
    ) where

import Control.Monad (forM_)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Text.Shakespeare.I18N (SomeMessage (..))
import Yesod.Core
    ( HandlerFor
    , Html
    , WidgetFor
    , defaultCsrfParamName
    , getRequest
    , handlerToWidget
    , reqToken
    , shamlet
    , toWidget
    , whamlet
    )
import Yesod.Form (FieldSettings (..))

import Userauth.Web.Format (tshow)

-- | The pure markup of the preset select of one date input: each option
-- carries the concrete day of its preset (resolved against today) as a
-- data attribute, and choosing one fills the date input right away
-- client-side (the select always follows its date input, so it is the
-- previous element sibling). The empty option keeps the typed value.
-- The server-side resolution of the preset params stays in the
-- application as the fallback for clients without JavaScript.
presetSelectH :: Text -> [(Text, Text, Text)] -> Html
presetSelectH name opts =
    [shamlet|
        <select .form-select name=#{name} onchange="if(this.value)this.previousElementSibling.value=this.options[this.selectedIndex].dataset.date">
            <option value="">preset
            $forall (v, d, l) <- opts
                <option value=#{v} data-date=#{d}>#{l}
    |]

-- | The pure markup of the from/to date inputs with their preset selects.
dateRangeInputsH :: [(Text, Text, Text)] -> Maybe Text -> Maybe Text -> Html
dateRangeInputsH opts mfrom mto =
    [shamlet|
        from <input type=date name=from value=#{fromMaybe "" mfrom}>
        #{presetSelectH "frompreset" opts}
        to <input type=date name=to value=#{fromMaybe "" mto}>
        #{presetSelectH "topreset" opts}
    |]

-- | The preset select of one date input, as a widget.
presetSelectW :: Text -> [(Text, Text, Text)] -> WidgetFor site ()
presetSelectW name opts = toWidget (presetSelectH name opts)

-- | The from/to date inputs with their preset selects, as a widget (the
-- pages that mix them with other filters inside one form).
dateRangeInputs
    :: [(Text, Text, Text)] -> Maybe Text -> Maybe Text -> WidgetFor site ()
dateRangeInputs opts mfrom mto = toWidget (dateRangeInputsH opts mfrom mto)

-- | The number of visible rows of every ctrl-click multi-select of the
-- shared pages, defined in this single place. Yesod's stock
-- multiSelectFieldList renders a bare @<select multiple>@ without a
-- size, which the browsers collapse to about four visible rows: far too
-- small to pick entries from a list of roles or subjects.
multiSelectRows :: Int
multiSelectRows = 20

-- | The 'FieldSettings' every yesod-form multi-select of the shared
-- pages uses: the label plus the shared 'multiSelectRows' size
-- attribute. Site-polymorphic like the rest of this module.
multiSelectSettings :: Text -> FieldSettings site
multiSelectSettings label = FieldSettings
    { fsLabel = SomeMessage label
    , fsTooltip = Nothing
    , fsId = Nothing
    , fsName = Nothing
    , fsAttrs = [("size", tshow multiSelectRows)]
    }

-- | The hidden CSRF-token field of the shared pages' raw (button-only)
-- POST forms, site-polymorphic twin of the apps' former local
-- @csrfTokenInput@: the forms rendered by yesod-form embed the token
-- automatically, these raw forms have to carry it themselves. No field
-- when this response has no token.
csrfTokenInputW :: WidgetFor site ()
csrfTokenInputW = do
    mtok <- handlerToWidget (reqToken <$> getRequest)
    forM_ mtok $ \tok ->
        toWidget
            [whamlet|<input type=hidden name=#{defaultCsrfParamName} value=#{tok}>|]

-- | The CSRF context of the pure page builders, moved here from the host
-- applications' common page module: the site's parameter
-- name and the token of the current response ('Nothing' when this
-- response carries none, e.g. a plain GET before the session created
-- one). The builders embed it with 'csrfHidden' inside every raw form.
data PageCtx = PageCtx
    { pcCsrfName :: Text
    , pcCsrfToken :: Maybe Text
    }

-- | The hidden CSRF input of a pure page builder, to be embedded INSIDE
-- every raw form (an input outside the form element is never submitted).
csrfHidden :: PageCtx -> Html
csrfHidden pc = case pcCsrfToken pc of
    Nothing -> mempty
    Just tok ->
        [shamlet|<input type=hidden name=#{pcCsrfName pc} value=#{tok}>|]

-- | The 'PageCtx' of the current response, for the shared handlers that
-- render through the pure page builders ('Userauth.Web.Groups').
uaPageCtx :: HandlerFor site PageCtx
uaPageCtx = PageCtx defaultCsrfParamName . reqToken <$> getRequest
