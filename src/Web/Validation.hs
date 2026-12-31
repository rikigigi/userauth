{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE FlexibleContexts #-}
-- | Permission-aware form validation.
--
-- SECURITY: Validators can check the RequestContext to enforce
-- permission-based rules. For example:
--   * "Only users with User write permission can assign roles"
--   * "Only users with Role write permission can set writeAll"
--   * "Self-scope users cannot change rows of other users"
--   * "You cannot grant a permission you do not have"
module Web.Validation
    ( -- * Validator type
      Validator
    , ValidationError (..)

      -- * Running validators
    , validate
    , validateWith
    , validateAll

      -- * Basic validators
    , requireField
    , requireNonEmpty
    , requireRange
    , requireMinLength
    , requireMaxLength
    , requireMatch

      -- * Permission validators
    , requirePermission
    , requireRowPermission
    , requireNotSelf
    , requireNotSystem
    , requireCanGrant

      -- * Combinators
    , allOf
    , anyOf
    , when'
    ) where

import Data.Proxy (Proxy (..))
import Data.Text (Text)
import qualified Data.Text as T
import Database.Persist (Key, ToBackendKey)
import Database.Persist.Sql (SqlBackend)

import qualified DbAuth
import qualified AuthModel
import Web.Context
    ( RequestContext (..)
    , ctxActor
    , ctxUserId
    )

-- | A validation error with a user-friendly message.
newtype ValidationError = ValidationError Text
    deriving (Eq, Show)

-- | A validator: takes the form data and the context, returns either
-- an error or the (possibly modified) data.
--
-- SECURITY: The context is passed to every validator, so validators
-- can enforce permission-based rules.
type Validator form = RequestContext -> form -> Either ValidationError form

-- | Run a list of validators in order. First failure stops validation.
validate :: [Validator form] -> Validator form
validate validators ctx form = go validators form
  where
    go [] f = Right f
    go (v:vs) f = case v ctx f of
        Left err -> Left err
        Right f' -> go vs f'

-- | Run validators and return the result (for use in handlers).
validateWith :: [Validator form] -> RequestContext -> form -> Either ValidationError form
validateWith validators ctx form = validate validators ctx form

-- | Run validators, collecting ALL errors (not just the first).
validateAll :: [Validator form] -> RequestContext -> form -> Either [ValidationError] form
validateAll validators ctx form = go validators form []
  where
    go [] f errs =
        if null errs then Right f else Left (reverse errs)
    go (v:vs) f errs = case v ctx f of
        Left err -> go vs f (err : errs)
        Right f' -> go vs f' errs

-- | Require a non-empty text field.
requireField
    :: Text              -- ^ field name (for error message)
    -> (form -> Text)    -- ^ getter
    -> Validator form
requireField name getter _ctx form =
    if T.null (T.strip (getter form))
        then Left (ValidationError ("The field " <> name <> " is required"))
        else Right form

-- | Alias for requireField.
requireNonEmpty :: Text -> (form -> Text) -> Validator form
requireNonEmpty = requireField

-- | Require an integer in a range.
requireRange
    :: Text -> Int -> Int
    -> (form -> Int)
    -> Validator form
requireRange name lo hi getter _ctx form =
    let v = getter form
    in if v < lo || v > hi
        then Left (ValidationError
            (name <> " must be between " <> T.pack (show lo)
                <> " and " <> T.pack (show hi)))
        else Right form

-- | Require a text field to have a minimum length.
requireMinLength
    :: Text -> Int
    -> (form -> Text)
    -> Validator form
requireMinLength name minLen getter _ctx form =
    if T.length (getter form) < minLen
        then Left (ValidationError
            (name <> " must be at least " <> T.pack (show minLen) <> " characters"))
        else Right form

-- | Require a text field to have a maximum length.
requireMaxLength
    :: Text -> Int
    -> (form -> Text)
    -> Validator form
requireMaxLength name maxLen getter _ctx form =
    if T.length (getter form) > maxLen
        then Left (ValidationError
            (name <> " must be at most " <> T.pack (show maxLen) <> " characters"))
        else Right form

-- | Require two fields to match (e.g. password confirmation).
requireMatch
    :: Text              -- ^ field name (for error message)
    -> (form -> Text)    -- ^ first field getter
    -> (form -> Text)    -- ^ second field getter
    -> Validator form
requireMatch name getter1 getter2 _ctx form =
    if getter1 form /= getter2 form
        then Left (ValidationError (name <> " fields do not match"))
        else Right form

-- | Require a table-level permission.
--
-- SECURITY: This validator checks the actor's permission set.
-- If the actor lacks the permission, validation fails with an error.
-- This is defense in depth: the route gate and DB gate also check,
-- but this gives a user-friendly error message.
requirePermission
    :: Text           -- ^ entity name
    -> DbAuth.Action  -- ^ read or write
    -> Validator form
requirePermission entity action ctx form =
    let target = DbAuth.Target entity Nothing Nothing
        ok = DbAuth.can (ctxActor ctx) action target
    in if ok
        then Right form
        else Left (ValidationError
            ("You do not have permission to " <> actionText action <> " " <> entity))
  where
    actionText DbAuth.ActRead = "read"
    actionText DbAuth.ActWrite = "write"

-- | Require a row-level permission.
--
-- SECURITY: Checks if the actor can perform the action on the specific row.
-- Used for edit forms: "can you edit THIS row?"
requireRowPermission
    :: (DbAuth.Protected e, ToBackendKey SqlBackend e)
    => Proxy e -> Key e -> e -> DbAuth.Action
    -> Validator form
requireRowPermission p k row action ctx form =
    let target = DbAuth.targetForSaved p k row
        ok = DbAuth.can (ctxActor ctx) action target
    in if ok
        then Right form
        else Left (ValidationError "You do not have permission to modify this row")

-- | Require that the target is not the acting user themselves.
--
-- SECURITY: Prevents self-privilege-escalation. Used in User editing:
-- a user cannot grant themselves admin roles.
requireNotSelf
    :: (form -> Key AuthModel.User)  -- ^ extract target user from form
    -> Validator form
requireNotSelf getter ctx form =
    if getter form == ctxUserId ctx
        then Left (ValidationError "You cannot modify your own account here (use /account)")
        else Right form

-- | Require that the target is not the system user.
--
-- SECURITY: The system user is the bootstrap admin. It must never be
-- editable or deletable through the web.
requireNotSystem
    :: (form -> AuthModel.User)  -- ^ extract target user from form
    -> Validator form
requireNotSystem getter _ctx form =
    if AuthModel.userIdent (getter form) == "system"
        then Left (ValidationError "The system user cannot be modified")
        else Right form

-- | Require that the actor can grant the specified permission.
--
-- SECURITY: Privilege escalation prevention. The actor cannot grant
-- a permission they don't have themselves.
requireCanGrant
    :: Text              -- ^ entity to grant
    -> DbAuth.Action     -- ^ action to grant (read or write)
    -> Validator form
requireCanGrant entity action ctx form =
    let target = DbAuth.Target entity Nothing Nothing
        ok = DbAuth.can (ctxActor ctx) action target
    in if ok
        then Right form
        else Left (ValidationError
            ("You cannot grant " <> actionText action <> " permission on "
                <> entity <> " (you do not have it yourself)"))
  where
    actionText DbAuth.ActRead = "read"
    actionText DbAuth.ActWrite = "write"

-- | All validators must pass (AND).
allOf :: [Validator form] -> Validator form
allOf = validate

-- | At least one validator must pass (OR).
anyOf :: [Validator form] -> Validator form
anyOf validators ctx form = go validators
  where
    go [] = Left (ValidationError "None of the required conditions are met")
    go (v:vs) = case v ctx form of
        Right f -> Right f
        Left _ -> go vs

-- | Run a validator only when a condition holds.
when'
    :: (form -> Bool)    -- ^ condition
    -> Validator form    -- ^ validator to run when condition is true
    -> Validator form
when' cond v ctx form =
    if cond form
        then v ctx form
        else Right form
