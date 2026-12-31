{-# LANGUAGE OverloadedStrings #-}
-- | Shared responsive CSS scaffolding for host web applications. Host
-- apps load Bootstrap 5 from the CDN and then layer the same custom app
-- styles on top, so the nav chrome, tables, badges and forms look
-- identical across apps and work on both smartphones and computers.
--
-- Usage in an app's 'defaultLayout' hamlet head:
--
-- > <head>
-- >     <title>...
-- >     <meta charset=utf-8>
-- >     <meta name=viewport content="width=device-width, initial-scale=1">
-- >     ^{bootstrapCDN}
-- >     <style>#{sharedAppStylesCss}
-- >     ^{pageHead pc}
--
-- The CDN tags are raw HTML (pre-escaped) so they work with Hamlet's
-- @^{...}@ interpolation; the custom CSS is plain 'Text' interpolated
-- inside a literal @<style>@ tag.
module Userauth.Web.Styles
    ( bootstrapCDN
    , sharedAppStylesCss
    ) where

import Text.Blaze.Html (preEscapedToHtml)
import Text.Hamlet (HtmlUrl)
import Data.Text (Text)

-- | Bootstrap 5 CSS + JS bundle from the jsDelivr CDN as raw 'HtmlUrl',
-- embeddable in a Hamlet @^{...}@ slot. The JS bundle powers the navbar
-- toggler on small screens. Integrity hashes pin the exact files.
-- Bootstrap 5.3.9 is the latest stable 5.x (released 2026-11-11);
-- Bootstrap 6 is still alpha-only (v6.0.0-alpha.1, 2026-10-08), not
-- production-ready, so we stay on the 5.x line.
bootstrapCDN :: HtmlUrl route
bootstrapCDN = \_ -> preEscapedToHtml (mconcat
    [ "<link rel=\"stylesheet\" " :: Text
    , "href=\"https://cdn.jsdelivr.net/npm/bootstrap@5.3.9/dist/css/bootstrap.min.css\" "
    , "integrity=\"sha384-yEPZ7jP9S0QKiUQ0m3jjsO4ProIW7wvR9gXkI7JOGa2XVsw53Yke2bsdkBbjmmiX\" "
    , "crossorigin=\"anonymous\">"
    , "<script src=\"https://cdn.jsdelivr.net/npm/bootstrap@5.3.9/dist/js/bootstrap.bundle.min.js\" "
    , "integrity=\"sha384-WyOxWvTyr1QaMPfiPJSv76iReVthorl5uWlFtZPyK0IEB0hGzo9y5Bp9mYanr8Bu\" "
    , "crossorigin=\"anonymous\"></script>"
    ] :: Text)

-- | The shared custom CSS (on top of Bootstrap 5) as plain 'Text', to be
-- embedded inside a literal @<style>@ tag in the app's Hamlet layout.
-- Shared across host apps so they share as much CSS as possible.
sharedAppStylesCss :: Text
sharedAppStylesCss = mconcat
    [ "/* shared app styles on top of Bootstrap 5 - shared across host applications */\n"
    , "body { background: #f6f6f6; }\n"
    , "main.container-fluid { max-width: 75rem; }\n"
    , "/* headings (Bootstrap styles the elements, these only add spacing) */\n"
    , ".page-title { margin: 0 0 1rem; }\n"
    , ".section-title { margin: 1.5rem 0 0.5rem; }\n"
    , ".subsection-title { margin: 1rem 0 0.4rem; }\n"
    , "/* sortable table headers (JS hook: .sort-arrow inside .th-sort) */\n"
    , ".th-sort { cursor: pointer; user-select: none; white-space: nowrap; }\n"
    , "/* tables: custom look on top of Bootstrap's .table; wrap wide tables in a .table-responsive div */\n"
    , "table.data-table { background: #fff; }\n"
    , "table.data-table th { background: #eef; }\n"
    , "table.totals { width: auto; margin: 0.5rem 0; }\n"
    , "/* badges */\n"
    , ".badge { white-space: nowrap; }\n"
    , ".badge-warn { background: #fde68a; color: #78350f; border: 1px solid #d97706; margin-right: 0.2rem; }\n"
    , ".badge-danger { background: #fecaca; color: #7f1d1d; border: 1px solid #dc2626; margin-right: 0.2rem; }\n"
    , ".badge-multi .seg { display: inline-block; padding: 0 0.3rem; border-radius: 0.3rem; }\n"
    , ".seg-white { background: #ffffff; color: #666; border: 1px solid #ccc; }\n"
    , ".seg-green-sat { background: #00a651; color: #ffffff; }\n"
    , ".seg-green { background: #a9e5bb; color: #14532d; }\n"
    , ".seg-red { background: #f5b7b1; color: #7f1d1d; }\n"
    , "tr.row-chiusa td { color: #888; }\n"
    , "/* step buttons */\n"
    , ".step-buttons { display: flex; gap: 0.4rem; flex-wrap: wrap; }\n"
    , ".step-form { display: inline; margin: 0; }\n"
    , ".step-current { font-weight: bold; border-style: double; }\n"
    , "/* dashboard filters */\n"
    , "#dash-filters p { display: flex; gap: 0.6rem; flex-wrap: wrap; align-items: center; }\n"
    , "h2.mese { margin: 1.2rem 0 0.3rem; }\n"
    , "/* timeline table */\n"
    , "table.timeline td.tl-edge { min-width: 16rem; }\n"
    , "table.timeline td.tl-id { white-space: nowrap; font-variant-numeric: tabular-nums; }\n"
    , "#timeline-pager { margin: 0.4rem 0; display: flex; gap: 0.25rem; align-items: center; flex-wrap: wrap; }\n"
    , "#timeline-pager button.cur { font-weight: bold; text-decoration: underline; }\n"
    , "td.tl-rif a.rif-link { white-space: nowrap; font-weight: 600; }\n"
    , "tr.tl-rif-highlight td { background: #fef3c7; outline: 2px solid #f59e0b; outline-offset: -2px; }\n"
    , "/* liquidi work boxes */\n"
    , ".work-box.liquidi { opacity: 0.55; }\n"
    , ".liquidi-toggle { margin: 0.3rem 0; font-size: 0.9em; }\n"
    , "/* calendar + matrix */\n"
    , ".cal { max-width: 42rem; table-layout: fixed; }\n"
    , ".cal th, .cal td { text-align: center; padding: 0.25rem 0; }\n"
    , ".cal-avail { background: #c8e6c9; }\n"
    , ".cal-unavail { background: #ffcdd2; }\n"
    , ".cal-today { outline: 2px solid #234; outline-offset: -2px; }\n"
    , ".cal a { display: block; color: inherit; text-decoration: none; }\n"
    , ".mx-neg { background: #c8e6c9; }\n"
    , "th.mx-unassigned, tr.mx-unassigned, td.mx-unassigned { background: #ffcdd2; }\n"
    , "th.mx-none, td.mx-none { background: #e0e0e0; }\n"
    , ".diff-old { color: #900; }\n"
    , ".diff-new { color: #070; }\n"
    , ".actions { display: flex; gap: 0.5rem; align-items: center; flex-wrap: wrap; }\n"
    , "/* small-screen tweaks */\n"
    , "@media (max-width: 576px) {\n"
    , "  main.container-fluid { padding: 0 .5rem; }\n"
    , "  table.data-table { font-size: .85rem; }\n"
    , "  .step-buttons { gap: .25rem; }\n"
    , "}\n"
    ]
