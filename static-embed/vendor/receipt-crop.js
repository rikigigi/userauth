/**
 * receipt-crop.js — the pure math of the receipt corner-crop +
 * perspective correction editor.
 *
 * Hand-rolled homography (zero dependencies — OpenCV.js ~8 MB rejected as
 * too heavy for this app): solve the 8-unknown projective transform from
 * 4 point correspondences (DLT, Gaussian elimination with partial
 * pivoting), then warp by INVERSE mapping with bilinear sampling
 * (forward mapping would leave holes).
 *
 * UMD-style: browser global `ReceiptCrop` AND `module.exports` for node,
 * so the math is unit-tested with node (see receipt-crop.test.js next to
 * this file; run: node static-embed/vendor/receipt-crop.test.js from the package root).
 *
 * The warp operates on plain { data, width, height } objects (ImageData-
 * compatible: data is a Uint8ClampedArray of RGBA bytes), so the same
 * code runs in the browser (canvas getImageData/putImageData) and in
 * node (synthetic buffers) without any DOM.
 *
 * Coordinate convention: points are { x, y } in PIXEL coordinates of the
 * source image; the destination rectangle is (0,0)-(outW,outH). Corners
 * are ordered TL, TR, BR, BL.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.ReceiptCrop = factory();
  }
}(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var MAX_LONG_EDGE = 1600; // same threshold as the image compression

  /**
   * Solve the homography mapping 4 source points to 4 destination points.
   * src/dst: arrays of 4 { x, y } (ordered TL, TR, BR, BL).
   * Returns the 3x3 matrix as a flat array of 9 (row-major, h[8] = 1),
   * or null when the system is degenerate (collinear/duplicate points).
   */
  function solveHomography(src, dst) {
    // DLT: for each correspondence (x,y) -> (u,v):
    //   [x y 1 0 0 0 -u*x -u*y] · h = u
    //   [0 0 0 x y 1 -v*x -v*y] · h = v
    // with h = [h11 h12 h13 h21 h22 h23 h31 h32]' and h33 = 1.
    var A = [];
    var b = [];
    for (var i = 0; i < 4; i++) {
      var x = src[i].x, y = src[i].y;
      var u = dst[i].x, v = dst[i].y;
      A.push([x, y, 1, 0, 0, 0, -u * x, -u * y]);
      b.push(u);
      A.push([0, 0, 0, x, y, 1, -v * x, -v * y]);
      b.push(v);
    }
    var h = solveLinear(A, b);
    if (h === null) { return null; }
    return [h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7], 1];
  }

  /**
   * Solve an n x n linear system A · x = b by Gaussian elimination with
   * partial pivoting. A: array of n rows (arrays of n numbers), b: array
   * of n numbers. Returns the solution array, or null when the matrix is
   * singular (within epsilon).
   */
  function solveLinear(A, b) {
    var n = b.length;
    var EPS = 1e-10;
    // augmented matrix (copy — do not mutate the caller's arrays)
    var M = [];
    for (var i = 0; i < n; i++) {
      M.push(A[i].slice().concat([b[i]]));
    }
    for (var col = 0; col < n; col++) {
      // partial pivoting: the largest |value| in this column below the diagonal
      var pivot = col;
      for (var r = col + 1; r < n; r++) {
        if (Math.abs(M[r][col]) > Math.abs(M[pivot][col])) { pivot = r; }
      }
      if (Math.abs(M[pivot][col]) < EPS) { return null; } // singular
      if (pivot !== col) {
        var tmp = M[col]; M[col] = M[pivot]; M[pivot] = tmp;
      }
      // eliminate below
      for (var r2 = col + 1; r2 < n; r2++) {
        var factor = M[r2][col] / M[col][col];
        if (factor === 0) { continue; }
        for (var c = col; c <= n; c++) {
          M[r2][c] -= factor * M[col][c];
        }
      }
    }
    // back-substitution
    var x = new Array(n);
    for (var i2 = n - 1; i2 >= 0; i2--) {
      var sum = M[i2][n];
      for (var j = i2 + 1; j < n; j++) {
        sum -= M[i2][j] * x[j];
      }
      x[i2] = sum / M[i2][i2];
    }
    return x;
  }

  /** Apply a flat 3x3 homography to a point { x, y } → { x, y }. */
  function applyHomography(h, pt) {
    var w = h[6] * pt.x + h[7] * pt.y + h[8];
    if (w === 0) { return { x: NaN, y: NaN }; }
    return {
      x: (h[0] * pt.x + h[1] * pt.y + h[2]) / w,
      y: (h[3] * pt.x + h[4] * pt.y + h[5]) / w
    };
  }

  /** Invert a flat 3x3 homography (adjugate / determinant). */
  function invertHomography(h) {
    var a = h[0], b = h[1], c = h[2];
    var d = h[3], e = h[4], f = h[5];
    var g = h[6], i = h[7], j = h[8];
    var A = e * j - f * i;
    var B = -(d * j - f * g);
    var C = d * i - e * g;
    var det = a * A + b * B + c * C;
    if (Math.abs(det) < 1e-12) { return null; }
    var inv = [
      A, -(b * j - c * i), (b * f - c * e),
      B, (a * j - c * g), -(a * f - c * d),
      C, -(a * i - b * g), (a * e - b * d)
    ];
    for (var k = 0; k < 9; k++) { inv[k] = inv[k] / det; }
    return inv;
  }

  /** Euclidean length of the segment p→q. */
  function dist(p, q) {
    var dx = p.x - q.x, dy = p.y - q.y;
    return Math.sqrt(dx * dx + dy * dy);
  }

  /**
   * The output rectangle size for a source quad (corners TL, TR, BR, BL):
   * width = average of the top/bottom edge lengths, height = average of
   * the left/right edge lengths; if the long edge exceeds MAX_LONG_EDGE
   * the output is scaled down proportionally (bounds the per-pixel loop
   * and matches the image-compression threshold). Returns
   * { width, height } (integers, at least 1).
   */
  function computeOutputSize(quad) {
    var top = dist(quad[0], quad[1]);
    var bottom = dist(quad[3], quad[2]);
    var left = dist(quad[0], quad[3]);
    var right = dist(quad[1], quad[2]);
    var w = (top + bottom) / 2;
    var h = (left + right) / 2;
    var longEdge = Math.max(w, h);
    if (longEdge > MAX_LONG_EDGE) {
      var scale = MAX_LONG_EDGE / longEdge;
      w = w * scale;
      h = h * scale;
    }
    return {
      width: Math.max(1, Math.round(w)),
      height: Math.max(1, Math.round(h))
    };
  }

  /**
   * The destination corners for the warp: the output rectangle
   * (0,0)-(outW,outH) as [TL, TR, BR, BL].
   */
  function dstCorners(outW, outH) {
    return [
      { x: 0, y: 0 },
      { x: outW, y: 0 },
      { x: outW, y: outH },
      { x: 0, y: outH }
    ];
  }

  /**
   * Bilinear sample of an RGBA buffer at fractional (x, y); out-of-bounds
   * samples clamp to the edge (the quad should stay inside the image —
   * the editor clamps the handles — but clamping is the safe fallback).
   * img: { data, width, height }. Returns [r, g, b, a].
   */
  function sampleBilinear(img, x, y) {
    var w = img.width, h = img.height;
    if (x < 0) { x = 0; }
    if (y < 0) { y = 0; }
    if (x > w - 1) { x = w - 1; }
    if (y > h - 1) { y = h - 1; }
    var x0 = Math.floor(x), y0 = Math.floor(y);
    var x1 = Math.min(x0 + 1, w - 1), y1 = Math.min(y0 + 1, h - 1);
    var fx = x - x0, fy = y - y0;
    var d = img.data;
    var i00 = (y0 * w + x0) * 4, i10 = (y0 * w + x1) * 4;
    var i01 = (y1 * w + x0) * 4, i11 = (y1 * w + x1) * 4;
    var out = [0, 0, 0, 0];
    for (var c = 0; c < 4; c++) {
      var top = d[i00 + c] * (1 - fx) + d[i10 + c] * fx;
      var bot = d[i01 + c] * (1 - fx) + d[i11 + c] * fx;
      out[c] = top * (1 - fy) + bot * fy;
    }
    return out;
  }

  /**
   * Warp the source image into the output rectangle: for each output
   * pixel, map through the INVERSE homography into the source and
   * bilinear-sample. src: { data, width, height }; quad: the 4 source
   * corners (TL, TR, BR, BL); outW/outH: the output size.
   * Returns { data: Uint8ClampedArray, width, height } (ImageData-
   * compatible), or null when the homography is degenerate.
   */
  function warpImageData(src, quad, outW, outH) {
    var h = solveHomography(quad, dstCorners(outW, outH));
    if (h === null) { return null; }
    var hinv = invertHomography(h);
    if (hinv === null) { return null; }
    var out = new Uint8ClampedArray(outW * outH * 4);
    for (var y = 0; y < outH; y++) {
      for (var x = 0; x < outW; x++) {
        // pixel centers: sample at (x + 0.5, y + 0.5) in output space
        var sp = applyHomography(hinv, { x: x + 0.5, y: y + 0.5 });
        var rgba = sampleBilinear(src, sp.x - 0.5, sp.y - 0.5);
        var o = (y * outW + x) * 4;
        out[o] = rgba[0];
        out[o + 1] = rgba[1];
        out[o + 2] = rgba[2];
        out[o + 3] = rgba[3];
      }
    }
    return { data: out, width: outW, height: outH };
  }

  return {
    MAX_LONG_EDGE: MAX_LONG_EDGE,
    solveHomography: solveHomography,
    solveLinear: solveLinear,
    applyHomography: applyHomography,
    invertHomography: invertHomography,
    computeOutputSize: computeOutputSize,
    dstCorners: dstCorners,
    sampleBilinear: sampleBilinear,
    warpImageData: warpImageData
  };
}));
