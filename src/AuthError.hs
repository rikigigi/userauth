{-# LANGUAGE OverloadedStrings #-}
-- | The error type of the userauth library.
--
-- Same policy as an application error type: routines whose failure is an
-- expected, user-diagnosable state return 'Either' 'AuthError';
-- violations of internal invariants (and authorization denials, thrown
-- from deep inside the audited write path) are thrown as a typed
-- exception via 'Control.Exception.throwIO', caught at the application's
-- top-level boundary. Applications using this library catch 'AuthError'
-- alongside their own error type.
module AuthError
    ( AuthError (..)
    , describe
    ) where

import Control.Exception (Exception)
import Data.Int (Int64)
import Data.Text (Text)
import qualified Data.Text as T

data AuthError
    = ErrNotAuthorized !Text
    -- ^ authorization: the acting user may not perform the action
    | ErrRevisionNotFound !Int64
    -- ^ restore: the pointed revision row no longer exists
    | ErrCurrentRowMissing !Int64
    -- ^ restore: the parent row of an existing revision is missing
    deriving (Eq, Show)

instance Exception AuthError

-- | Human-readable message, for the CLI (stderr) and the web pages.
describe :: AuthError -> Text
describe e = case e of
    ErrNotAuthorized msg ->
        "not authorized: " <> msg
    ErrRevisionNotFound k ->
        "the revision row to restore (#" <> T.pack (show k) <> ") no longer exists"
    ErrCurrentRowMissing k ->
        "the row of revision #" <> T.pack (show k) <> " is missing"
