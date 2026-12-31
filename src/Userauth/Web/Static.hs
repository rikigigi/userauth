{-# LANGUAGE OverloadedStrings #-}
-- | Shared static-file serving for every app: the safe on-disk reader
-- ('readStaticFile') plus the site-polymorphic route handler
-- ('serveStaticRel'), so each app only wires its own static dir (the
-- two former per-app copies were identical).
--
-- The file is read STRICTLY ('Data.ByteString.readFile'): a lazy
-- 'System.IO.hGetContents' inside 'withFile' throws
-- \"delayed read on closed handle\" once the handle is closed, which is
-- what broke every static download in the docker deployment.
--
-- SECURITY ('readStaticFile'):
--   * The resolved path must stay inside the static dir, component-wise
--     (no @..@ traversal, and a sibling dir sharing a name prefix does
--     not pass either).
--   * Symlinks are refused: a symlink inside the static dir could point
--     anywhere on the filesystem.
--   * Only regular files are served.
module Userauth.Web.Static
    ( readStaticFile
    , serveStaticRel
    , contentTypeFor
    ) where

import Control.Exception (try, IOException)
import qualified Data.ByteString as BS
import Data.List (isPrefixOf)
import System.Directory (canonicalizePath, doesFileExist)
import System.FilePath ((</>), normalise, pathSeparator, splitDirectories)
import System.Posix.Files (getSymbolicLinkStatus, isRegularFile, isSymbolicLink)
import Yesod.Core
    ( ContentType
    , HandlerFor
    , TypedContent (..)
    , getYesod
    , liftIO
    , notFound
    , toContent
    )

-- | Read a file from the static dir safely and STRICTLY: the canonicalised
-- path must stay inside staticDir, and the entry must be a regular file
-- (not a symlink). Returns Nothing on any violation. The returned bytes
-- are fully read before the file handle is closed, so they can be used
-- after this action returns.
readStaticFile :: FilePath -> FilePath -> IO (Maybe BS.ByteString)
readStaticFile staticDir relPath = do
    let raw = normalise (staticDir </> relPath)
        root = normalise staticDir
    -- path traversal check on the CANONICALISED path: normalise alone does
    -- not resolve "..", so "dir/../secret" would pass a raw prefix check
    canonRoot <- canonicalizePath staticDir
    canonRaw <- canonicalizePath raw
    if not (inside canonRoot canonRaw)
        then pure Nothing
        else do
            -- symlink check on every path component
            r <- try (checkNoSymlinks root raw) :: IO (Either IOException Bool)
            case r of
                Left _ -> pure Nothing
                Right False -> pure Nothing -- a component is a symlink
                Right True -> do
                    exists <- doesFileExist raw
                    if not exists
                        then pure Nothing
                        else do
                            st <- getSymbolicLinkStatus raw
                            if isSymbolicLink st || not (isRegularFile st)
                                then pure Nothing
                                else do
                                    -- strict read: no lazy handle escapes
                                    r2 <- try (BS.readFile raw) :: IO (Either IOException BS.ByteString)
                                    case r2 of
                                        Left _ -> pure Nothing
                                        Right bs -> pure (Just bs)

-- | raw is inside root when it is root itself or every path component of
-- raw after root is a real component of root (so a sibling directory that
-- merely shares a name prefix, e.g. \/srv\/static-evil for root
-- \/srv\/static, does NOT pass).
inside :: FilePath -> FilePath -> Bool
inside root raw = raw == root || (root ++ [pathSeparator]) `isPrefixOf` raw

-- | Walk every component of the path from root to target and verify none
-- is a symlink. Returns False if any component is a symlink.
checkNoSymlinks :: FilePath -> FilePath -> IO Bool
checkNoSymlinks root target = do
    let rel = drop (length root) target
        -- splitDirectories keeps the leading root component ("/"); drop it
        parts = filter (\p -> not (null p) && p /= [pathSeparator]) (splitDirectories rel)
    go root parts
  where
    go _ [] = pure True
    go acc (p:ps) = do
        let next = acc </> p
        st <- getSymbolicLinkStatus next
        if isSymbolicLink st
            then pure False
            else go next ps

-- | Serve one file of the app's static dir: the app passes its static-dir
-- accessor (e.g. @appStaticDir@) and the path relative to the static dir
-- (e.g. @\"app.css\"@ or @\"vendor/bootstrap/bootstrap.min.css\"@).
-- Re-read on every request, so files can be edited and the browser
-- refreshed without recompiling or restarting.
serveStaticRel :: (site -> FilePath) -> FilePath -> HandlerFor site TypedContent
serveStaticRel staticDirOf relPath = do
    app <- getYesod
    mcontent <- liftIO $ readStaticFile (staticDirOf app) relPath
    case mcontent of
        Nothing -> notFound
        Just content -> pure $ TypedContent (contentTypeFor relPath) (toContent content)

-- | Content type by file extension.
contentTypeFor :: FilePath -> ContentType
contentTypeFor fp
    | ".css" `isSuffixOf` fp = "text/css; charset=utf-8"
    | ".js"  `isSuffixOf` fp = "application/javascript; charset=utf-8"
    | otherwise = "application/octet-stream"
  where
    isSuffixOf suf s = reverse suf `isPrefixOf` reverse s
