{-# LANGUAGE OverloadedStrings #-}
-- | The shared static-file serving of "Userauth.Web.Static": the strict
-- read (regression: a lazy hGetContents inside withFile threw
-- \"delayed read on closed handle\" in the docker deployment) and the
-- security refusals (path traversal, prefix-sibling dirs, symlinks,
-- non-regular files).
module WebStaticSpec (spec) where

import qualified Data.ByteString as BS
import System.Directory
    ( createDirectoryIfMissing
    , getTemporaryDirectory
    , removePathForcibly
    )
import System.FilePath ((</>), takeFileName)
import System.Posix.Files (createSymbolicLink)
import System.Posix.Process (getProcessID)
import Test.Hspec

import Userauth.Web.Static

spec :: Spec
spec = do
    describe "readStaticFile" $ do
        it "reads a regular file strictly: content is fully available after return" $
            withStaticDir $ \dir -> do
                BS.writeFile (dir </> "app.css") "body { color: red }\n"
                r <- readStaticFile dir "app.css"
                r `shouldBe` Just "body { color: red }\n"
        it "serves files in subdirectories" $
            withStaticDir $ \dir -> do
                createDirectoryIfMissing True (dir </> "vendor" </> "bootstrap")
                BS.writeFile (dir </> "vendor" </> "bootstrap" </> "x.js") "console.log(1)"
                r <- readStaticFile dir "vendor/bootstrap/x.js"
                r `shouldBe` Just "console.log(1)"
        it "serves a .. that resolves back inside the static dir" $
            withStaticDir $ \dir -> do
                createDirectoryIfMissing True (dir </> "sub")
                BS.writeFile (dir </> "app.css") "ok"
                r <- readStaticFile dir "sub/../app.css"
                r `shouldBe` Just "ok"
        it "refuses a missing file" $
            withStaticDir $ \dir -> do
                r <- readStaticFile dir "nope.css"
                r `shouldBe` Nothing
        it "refuses path traversal outside the static dir" $
            withStaticDir $ \dir -> do
                tmp <- getTemporaryDirectory
                BS.writeFile (tmp </> "webstatic-secret.txt") "secret"
                r <- readStaticFile dir "../webstatic-secret.txt"
                r `shouldBe` Nothing
                removePathForcibly (tmp </> "webstatic-secret.txt")
        it "refuses a sibling directory that shares the name prefix" $
            withStaticDir $ \dir -> do
                let sibling = dir ++ "-evil"
                createDirectoryIfMissing True sibling
                BS.writeFile (sibling </> "secret.txt") "secret"
                r <- readStaticFile dir ("../" ++ takeFileName sibling ++ "/secret.txt")
                r `shouldBe` Nothing
                removePathForcibly sibling
        it "refuses a symlinked file inside the static dir" $
            withStaticDir $ \dir -> do
                tmp <- getTemporaryDirectory
                let outside = tmp </> "webstatic-outside.css"
                BS.writeFile outside "pwned"
                createSymbolicLink outside (dir </> "evil.css")
                r <- readStaticFile dir "evil.css"
                r `shouldBe` Nothing
                removePathForcibly outside
        it "refuses a path through a symlinked directory component" $
            withStaticDir $ \dir -> do
                tmp <- getTemporaryDirectory
                let realSub = tmp </> "webstatic-real"
                createDirectoryIfMissing True realSub
                BS.writeFile (realSub </> "x.css") "pwned"
                createSymbolicLink realSub (dir </> "vendor")
                r <- readStaticFile dir "vendor/x.css"
                r `shouldBe` Nothing
                removePathForcibly realSub
    describe "contentTypeFor" $ do
        it "maps css and js, defaults to octet-stream" $ do
            contentTypeFor "app.css" `shouldBe` "text/css; charset=utf-8"
            contentTypeFor "vendor/bootstrap/bootstrap.bundle.min.js" `shouldBe` "application/javascript; charset=utf-8"
            contentTypeFor "font.woff2" `shouldBe` "application/octet-stream"

-- | Run the action with a fresh unique static dir under the temp dir, and
-- remove the dir afterwards (forcibly: it may contain symlinks).
withStaticDir :: (FilePath -> IO a) -> IO a
withStaticDir action = do
    tmp <- getTemporaryDirectory
    pid <- getProcessID
    let dir = tmp </> ("userauth-webstatic-" ++ show pid)
    removePathForcibly dir
    createDirectoryIfMissing True dir
    r <- action dir
    removePathForcibly dir
    pure r
