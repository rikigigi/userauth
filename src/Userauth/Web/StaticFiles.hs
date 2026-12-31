{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TemplateHaskell #-}
-- | Embedded static files + the startup \"ensure\" logic.
--
-- The static assets (default app.css + vendored Bootstrap 5.3.9) are
-- embedded in the binary via 'Data.FileEmbed'. At startup, when the
-- static dir is configured and ensure-static is on, the app creates the
-- static dir and writes every embedded file that does NOT yet exist
-- (create-if-not-present, NEVER overwrite) — so the deployment is
-- self-contained and local edits to the static files are preserved across
-- restarts.
--
-- Security: the serving handler in each host app must
-- refuse symlinks and any path that escapes the static dir.
module Userauth.Web.StaticFiles
    ( EmbeddedFile (..)
    , embeddedStaticFiles
    , EnsureStaticResult (..)
    , ensureStaticDir
    ) where

import Control.Exception (try, IOException)
import Data.FileEmbed (embedFile)
import Data.List (isPrefixOf)
import qualified Data.ByteString as BS
import System.Directory
    ( createDirectoryIfMissing
    , doesFileExist
    )
import System.FilePath ((</>), takeDirectory, normalise)
import System.IO (IOMode (..), withFile)

-- | One embedded file: its path relative to the static dir and its bytes.
data EmbeddedFile = EmbeddedFile
    { efPath :: FilePath
    , efBytes :: BS.ByteString
    }

-- | All embedded static files, relative to the static dir root:
--
--   app.css                              the default custom CSS
--   vendor/bootstrap/bootstrap.min.css
--   vendor/bootstrap/bootstrap.bundle.min.js
--   vendor/browser-image-compression.js  the receipt image
--                                        preprocessor (MIT, (c) Donald
--                                        Chan; the license text ships
--                                        next to it)
--   vendor/browser-image-compression.LICENSE.txt
--   vendor/receipt-crop.js             the corner-crop + perspective
--                                        math (library code, kept here
--                                        like app.css; node-tested by
--                                        receipt-crop.test.js, NOT embedded)
embeddedStaticFiles :: [EmbeddedFile]
embeddedStaticFiles =
    [ EmbeddedFile "app.css" $(embedFile "static-embed/app.css")
    , EmbeddedFile "vendor/bootstrap/bootstrap.min.css" $(embedFile "static-embed/vendor/bootstrap/bootstrap.min.css")
    , EmbeddedFile "vendor/bootstrap/bootstrap.bundle.min.js" $(embedFile "static-embed/vendor/bootstrap/bootstrap.bundle.min.js")
    , EmbeddedFile "vendor/browser-image-compression.js" $(embedFile "static-embed/vendor/browser-image-compression.js")
    , EmbeddedFile "vendor/browser-image-compression.LICENSE.txt" $(embedFile "static-embed/vendor/browser-image-compression.LICENSE.txt")
    , EmbeddedFile "vendor/receipt-crop.js" $(embedFile "static-embed/vendor/receipt-crop.js")
    ]

-- | The result of one ensure run.
data EnsureStaticResult = EnsureStaticResult
    { esrCreated :: [FilePath] -- ^ files written (were missing)
    , esrSkipped :: [FilePath] -- ^ files already present (NOT overwritten)
    , esrErrors :: [String]    -- ^ write failures
    }
    deriving (Show)

-- | Ensure the static dir exists and contains every embedded file.
-- CREATE-IF-NOT-PRESENT: existing files are never overwritten, so local
-- edits survive restarts. Subdirectories are created as needed.
--
-- The staticDir must be a plain directory path; no symlink resolution is
-- done here (the serving handler is responsible for that).
ensureStaticDir :: FilePath -> IO EnsureStaticResult
ensureStaticDir staticDir = do
    createDirectoryIfMissing True staticDir
    results <- mapM ensureOne embeddedStaticFiles
    pure EnsureStaticResult
        { esrCreated = concatMap createdOf results
        , esrSkipped = concatMap skippedOf results
        , esrErrors = concatMap errorsOf results
        }
  where
    createdOf (a, _, _) = a
    skippedOf (_, b, _) = b
    errorsOf (_, _, c) = c
    ensureOne ef = do
        let target = normalise (staticDir </> efPath ef)
        -- safety: the target must stay inside staticDir
        if not (normalise staticDir `isPrefixOf` target)
            then pure ([], [], ["path escapes static dir: " ++ efPath ef])
            else do
                createDirectoryIfMissing True (takeDirectory target)
                exists <- doesFileExist target
                if exists
                    then pure ([efPath ef], [], [])
                    else do
                        r <- try (withFile target WriteMode $ \h -> BS.hPut h (efBytes ef)) :: IO (Either IOException ())
                        case r of
                            Right () -> pure ([efPath ef], [], [])
                            Left e -> pure ([], [], ["cannot write " ++ target ++ ": " ++ show e])
