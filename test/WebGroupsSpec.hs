{-# LANGUAGE OverloadedStrings #-}
-- | The pure parts of the shared groups admin pages: the
-- page bodies (rendered to HTML here, like the applications' page-builder
-- tests), the list-row and member/candidate builders, the raw form
-- parameter parsers and the CSRF hidden input of the page context -
-- asserted without a running site.
module WebGroupsSpec (spec) where

import Data.Int (Int64)
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Lazy as TL
import Data.Time.Calendar (fromGregorian)
import Data.Time.Clock (UTCTime (..))
import Database.Persist (Entity (..))
import Database.Persist.Sqlite (fromSqlKey, toSqlKey)
import Test.Hspec
import Text.Blaze.Html (Html)
import Text.Blaze.Html.Renderer.Text (renderHtml)

import qualified AuthModel
import Userauth.Web.Format (tshow)
import Userauth.Web.Groups
    ( GroupDetailPage (..)
    , GroupListRow (..)
    , GroupMemberRow (..)
    , GroupsListPage (..)
    , groupDetailPage
    , groupNameParam
    , groupsListPage
    , memberUserKeyParam
    , mkGroupListRows
    , mkGroupMembers
    )
import Userauth.Web.Widgets (PageCtx (..), csrfHidden)

testTime :: UTCTime
testTime = UTCTime (fromGregorian 2026 10 18) 0

pageText :: Html -> Text
pageText = TL.toStrict . renderHtml

testPageCtx :: PageCtx
testPageCtx = PageCtx "_csrf" (Just "token")

mkGroup :: Text -> AuthModel.Group
mkGroup name = AuthModel.Group
    { AuthModel.groupName = name
    , AuthModel.groupCreatedAt = testTime
    }

mkUser :: Text -> Text -> AuthModel.User
mkUser ident display = AuthModel.User
    { AuthModel.userIdent = ident
    , AuthModel.userDisplayName = display
    , AuthModel.userPasswordHash = Just "h"
    , AuthModel.userTotpSecret = Nothing
    , AuthModel.userTotpLastStep = Nothing
    , AuthModel.userTotpPendingSecret = Nothing
    , AuthModel.userMustChangePassword = False
    , AuthModel.userTotpExempt = True
    , AuthModel.userCreatedAt = testTime
    }

mkMembership :: Int64 -> Int64 -> AuthModel.UserGroup
mkMembership uid gid = AuthModel.UserGroup
    { AuthModel.userGroupUserId = toSqlKey uid
    , AuthModel.userGroupGroupId = toSqlKey gid
    , AuthModel.userGroupCreatedAt = testTime
    }

spec :: Spec
spec = describe "Userauth.Web.Groups (pure parts)" $ do
    describe "groupNameParam" $ do
        it "strips the posted name and keeps it" $
            groupNameParam "  grp " `shouldBe` Just "grp"
        it "maps an empty or blank name to Nothing" $ do
            groupNameParam "" `shouldBe` Nothing
            groupNameParam "   " `shouldBe` Nothing
    describe "memberUserKeyParam" $ do
        it "parses a bare SQL id" $
            memberUserKeyParam (Just "42") `shouldBe` Just 42
        it "rejects a missing or garbage param" $ do
            memberUserKeyParam Nothing `shouldBe` Nothing
            memberUserKeyParam (Just "abc") `shouldBe` Nothing
            memberUserKeyParam (Just "42x") `shouldBe` Nothing
    describe "mkGroupListRows" $ do
        it "builds one row per group with its member count and detail URL" $ do
            let groups =
                    [ Entity (toSqlKey 1) (mkGroup "staff")
                    , Entity (toSqlKey 2) (mkGroup "empty")
                    ]
                memberships =
                    [ Entity (toSqlKey 10) (mkMembership 5 1)
                    , Entity (toSqlKey 11) (mkMembership 6 1)
                    ]
                rows = mkGroupListRows groups memberships (\gk -> "/admin/groups/" <> tshow (fromSqlKey gk))
            map glrName rows `shouldBe` ["staff", "empty"]
            map glrMembers rows `shouldBe` [2, 0]
            map glrDetailUrl rows `shouldBe` ["/admin/groups/1", "/admin/groups/2"]
            map glrCreatedAt rows `shouldBe` [tshow testTime, tshow testTime]
    describe "mkGroupMembers" $ do
        it "splits the users into member rows (with remove URLs) and candidates" $ do
            let users =
                    [ Entity (toSqlKey 5) (mkUser "amy" "Amy A")
                    , Entity (toSqlKey 6) (mkUser "bob" "Bob B")
                    ]
                memberships = [Entity (toSqlKey 10) (mkMembership 5 1)]
                (memberRows, candidates) =
                    mkGroupMembers users memberships (toSqlKey 1)
                        (\uk -> "/admin/groups/1/members/" <> tshow (fromSqlKey uk) <> "/remove")
            map gmrIdent memberRows `shouldBe` ["amy"]
            map gmrDisplay memberRows `shouldBe` ["Amy A"]
            map gmrRemoveUrl memberRows `shouldBe` ["/admin/groups/1/members/5/remove"]
            candidates `shouldBe` [("6", "bob (Bob B)")]
        it "has no members and every user as candidate when the group is empty" $ do
            let users = [Entity (toSqlKey 5) (mkUser "amy" "Amy A")]
                (memberRows, candidates) = mkGroupMembers users [] (toSqlKey 1) (\_ -> "u")
            memberRows `shouldBe` []
            candidates `shouldBe` [("5", "amy (Amy A)")]
    describe "csrfHidden" $ do
        it "renders the hidden input when the response carries a token" $
            pageText (csrfHidden testPageCtx)
                `shouldBe` "<input type=\"hidden\" name=\"_csrf\" value=\"token\">\n"
        it "renders nothing without a token" $
            pageText (csrfHidden (PageCtx "_csrf" Nothing)) `shouldBe` ""
    describe "groupsListPage" $ do
        it "renders the create form, the CSRF token and the group rows" $ do
            let page = groupsListPage GroupsListPage
                    { glpCtx = testPageCtx
                    , glpCreateUrl = "/admin/groups"
                    , glpRows =
                        [ GroupListRow
                            { glrName = "staff"
                            , glrCreatedAt = "2026-10-18"
                            , glrMembers = 2
                            , glrDetailUrl = "/admin/groups/1"
                            }
                        ]
                    }
                t = pageText page
            t `shouldSatisfy` T.isInfixOf "<h1 class=\"page-title\">Groups"
            t `shouldSatisfy` T.isInfixOf "action=\"/admin/groups\""
            t `shouldSatisfy` T.isInfixOf "name=\"_csrf\""
            t `shouldSatisfy` T.isInfixOf "href=/admin/groups/1"
            t `shouldSatisfy` T.isInfixOf "staff"
            t `shouldSatisfy` T.isInfixOf ">2<"
        it "renders the empty state" $ do
            let page = groupsListPage GroupsListPage
                    { glpCtx = testPageCtx
                    , glpCreateUrl = "/admin/groups"
                    , glpRows = []
                    }
            pageText page `shouldSatisfy` T.isInfixOf "No groups yet."
    describe "groupDetailPage" $ do
        it "renders the rename/delete/members forms and the member rows" $ do
            let page = groupDetailPage GroupDetailPage
                    { gdpCtx = testPageCtx
                    , gdpName = "staff"
                    , gdpCreatedAt = "2026-10-18"
                    , gdpRenameUrl = "/admin/groups/1/rename"
                    , gdpDeleteUrl = "/admin/groups/1/delete"
                    , gdpAddMemberUrl = "/admin/groups/1/members"
                    , gdpMembers =
                        [ GroupMemberRow
                            { gmrIdent = "amy"
                            , gmrDisplay = "Amy A"
                            , gmrRemoveUrl = "/admin/groups/1/members/5/remove"
                            }
                        ]
                    , gdpCandidates = [("6", "bob (Bob B)")]
                    }
                t = pageText page
            t `shouldSatisfy` T.isInfixOf "<h1 class=\"page-title\">Group staff"
            t `shouldSatisfy` T.isInfixOf "action=\"/admin/groups/1/rename\""
            t `shouldSatisfy` T.isInfixOf "action=\"/admin/groups/1/delete\""
            t `shouldSatisfy` T.isInfixOf "action=\"/admin/groups/1/members\""
            t `shouldSatisfy` T.isInfixOf "action=\"/admin/groups/1/members/5/remove\""
            t `shouldSatisfy` T.isInfixOf "amy"
            t `shouldSatisfy` T.isInfixOf "Amy A"
            t `shouldSatisfy` T.isInfixOf "value=\"6\""
            t `shouldSatisfy` T.isInfixOf "bob (Bob B)"
            t `shouldSatisfy` T.isInfixOf "delete group"
        it "renders the empty members state" $ do
            let page = groupDetailPage GroupDetailPage
                    { gdpCtx = testPageCtx
                    , gdpName = "staff"
                    , gdpCreatedAt = "2026-10-18"
                    , gdpRenameUrl = "r"
                    , gdpDeleteUrl = "d"
                    , gdpAddMemberUrl = "m"
                    , gdpMembers = []
                    , gdpCandidates = []
                    }
            pageText page `shouldSatisfy` T.isInfixOf "No members."
