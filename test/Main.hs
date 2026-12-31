module Main (main) where

import Test.Hspec
import qualified AuthSpec
import qualified CliSpec
import qualified GroupsSpec
import qualified SubjectSpec
import qualified TableSpec
import qualified UnixAccessSpec
import qualified UnixDecisionSpec
import qualified UnixPermSpec
import qualified UsersSpec
import qualified WebAccountSpec
import qualified WebAuditSpec
import qualified WebAuthSpec
import qualified WebFormatSpec
import qualified WebGroupsSpec
import qualified WebRolesSpec
import qualified WebStaticSpec
import qualified WebUserDetailSpec
import qualified WebWidgetsSpec

main :: IO ()
main = hspec $ do
    AuthSpec.spec
    CliSpec.spec
    GroupsSpec.spec
    SubjectSpec.spec
    TableSpec.spec
    UnixPermSpec.spec
    UnixDecisionSpec.spec
    UnixAccessSpec.spec
    UsersSpec.spec
    WebAccountSpec.spec
    WebAuditSpec.spec
    WebAuthSpec.spec
    WebFormatSpec.spec
    WebGroupsSpec.spec
    WebRolesSpec.spec
    WebStaticSpec.spec
    WebUserDetailSpec.spec
    WebWidgetsSpec.spec
