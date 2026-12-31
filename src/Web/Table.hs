{-# LANGUAGE OverloadedStrings #-}
-- | The abstracted sortable table widget shared by every list page: the
-- column descriptions (sortable value + cell renderer) of one table, plus
-- the generic rendering that reads the repeated @sort@ \/ @dir@ query
-- parameters (multi-column sorting, pairs by position), turns every
-- column header into a sort link that preserves the other query
-- parameters (the filters) and the rest of the sort state, and sorts
-- the rows by the requested columns in order (the first pair is the
-- primary key, the next ones the tie-breaks).
--
-- A column with an empty key renders a plain header cell and is never
-- sorted (e.g. the checkbox column of the bulk operations).
--
-- A column can also carry an optional tooltip (the additive 'ColTip'
-- variant, or 'withColTooltip'): rendered as a @title@ attribute on the
-- column header cell only when set, e.g. the long description of a report
-- on the dashboard money columns. The widget itself stays agnostic of what
-- the tooltip describes.
--
-- A column can additionally carry optional per-row DATA ATTRIBUTES (the
-- additive 'ColTipData' variant, or 'withColDataAttrs'): a
-- @row -> [(Text, Text)]@ of attribute name \/ value pairs rendered as
-- attributes (typically @data-*@) on the cell's @<td>@ when the list is
-- non-empty - e.g. the @data-report@ \/ @data-placement@ \/ @data-value@
-- attributes of a host app's custom-JS contract on its dashboard cells.
-- The widget stays agnostic of what the attributes
-- describe; the plain 'Col' \/ 'ColTip' constructors render a byte-identical
-- plain @<td>@.
--
-- This is the widget lifted from a host application's table handlers into
-- the userauth library, so that every Yesod application can reuse it; a
-- dedicated widget package comes
-- later. The implementation is split into "Web.Table.Core" (sort values,
-- sort state, columns) and "Web.Table.Render" (the table rendering);
-- everything is polymorphic over the Yesod site type, so this module
-- depends on no application's @Foundation@.
module Web.Table
    ( SortVal (..)
    , SortDir (..)
    , Col (..)
    , colTooltip
    , colDataAttrsOf
    , withColTooltip
    , withColDataAttrs
    , cellTextHtml
    , cellShowHtml
    , optCellHtml
    , cellText
    , cellShow
    , textCol
    , showCol
    , optShowCol
    , dirText
    , parseSorts
    , readSorts
    , sortRows
    , toggleSort
    , tableWidget
    , tableWidgetRowClass
    , hiddenSortParams
    , sortLinkParams
    , sortMarker
    , thLabelHtml
    , thSortHtml
    , tdCellHtml
    , tdOpenTag
    , escAttrVal
    , mapCol
    ) where

import Web.Table.Core
import Web.Table.Render
