/**
 * receipt-crop.test.js — node unit tests of the receipt-crop.js pure math
 * (library JS, not part of the Haskell stack suites): run
 * manually with:
 *
 *   node static-embed/vendor/receipt-crop.test.js   (from the package root)
 *
 * Exits non-zero on the first failure; prints a summary line on success.
 */
'use strict';

var RC = require('./receipt-crop.js');

var failures = 0;
var checks = 0;

function check(name, cond) {
  checks = checks + 1;
  if (!cond) {
    failures = failures + 1;
    console.error('FAIL: ' + name);
  }
}

function near(a, b, eps) {
  return Math.abs(a - b) <= (eps === undefined ? 1e-6 : eps);
}

function ptNear(p, x, y, eps) {
  return near(p.x, x, eps) && near(p.y, y, eps);
}

/* ---------------------------------------------------------- solveLinear */

(function () {
  // 2x2 system with a known solution
  var x = RC.solveLinear([[2, 1], [1, -1]], [5, 1]); // 2a+b=5, a-b=1 → a=2, b=1
  check('solveLinear 2x2 solution', x !== null && near(x[0], 2) && near(x[1], 1));
  // singular matrix → null
  var s = RC.solveLinear([[1, 2], [2, 4]], [3, 6]);
  check('solveLinear singular → null', s === null);
  // partial pivoting: zero on the diagonal, non-zero below
  var p = RC.solveLinear([[0, 1], [1, 0]], [3, 4]); // b=3, a=4
  check('solveLinear partial pivoting', p !== null && near(p[0], 4) && near(p[1], 3));
})();

/* ------------------------------------------------------ solveHomography */

(function () {
  // identity: source quad == destination rectangle
  var src = [{ x: 0, y: 0 }, { x: 100, y: 0 }, { x: 100, y: 200 }, { x: 0, y: 200 }];
  var dst = RC.dstCorners(100, 200);
  var h = RC.solveHomography(src, dst);
  check('homography identity not null', h !== null);
  check('homography identity h11', near(h[0], 1));
  check('homography identity h22', near(h[4], 1));
  check('homography identity h33', near(h[8], 1));
  check('homography identity off-diagonals', near(h[1], 0) && near(h[3], 0) && near(h[6], 0) && near(h[7], 0));

  // round-trip: mapping the 4 source corners through H reproduces the
  // destination corners exactly (the defining property)
  var quad = [{ x: 10, y: 20 }, { x: 310, y: 40 }, { x: 290, y: 420 }, { x: 30, y: 400 }];
  var out = RC.dstCorners(280, 380);
  var h2 = RC.solveHomography(quad, out);
  check('homography perspective not null', h2 !== null);
  var ok = true;
  for (var i = 0; i < 4; i++) {
    var m = RC.applyHomography(h2, quad[i]);
    if (!ptNear(m, out[i].x, out[i].y, 1e-6)) { ok = false; }
  }
  check('homography round-trip corners', ok);

  // projective invariant: the intersection of the quad's diagonals maps
  // to the intersection of the rectangle's diagonals (projective maps
  // preserve line incidence — NOT centroids, which only affine maps do)
  function lineIntersection(p1, p2, p3, p4) {
    var d = (p1.x - p2.x) * (p3.y - p4.y) - (p1.y - p2.y) * (p3.x - p4.x);
    var a = p1.x * p2.y - p1.y * p2.x;
    var b = p3.x * p4.y - p3.y * p4.x;
    return {
      x: (a * (p3.x - p4.x) - (p1.x - p2.x) * b) / d,
      y: (a * (p3.y - p4.y) - (p1.y - p2.y) * b) / d
    };
  }
  var diagSrc = lineIntersection(quad[0], quad[2], quad[1], quad[3]);
  var mDiag = RC.applyHomography(h2, diagSrc);
  check('homography diagonal intersection maps to rectangle center', ptNear(mDiag, 140, 190, 1e-6));

  // degenerate: collinear points → null (no crash)
  var col = [{ x: 0, y: 0 }, { x: 10, y: 10 }, { x: 20, y: 20 }, { x: 30, y: 30 }];
  var hd = RC.solveHomography(col, RC.dstCorners(100, 100));
  check('homography collinear → null', hd === null);

  // duplicate points → null
  var dup = [{ x: 5, y: 5 }, { x: 5, y: 5 }, { x: 50, y: 50 }, { x: 5, y: 50 }];
  var hd2 = RC.solveHomography(dup, RC.dstCorners(100, 100));
  check('homography duplicate → null', hd2 === null);
})();

/* --------------------------------------------------- invertHomography */

(function () {
  var quad = [{ x: 10, y: 20 }, { x: 310, y: 40 }, { x: 290, y: 420 }, { x: 30, y: 400 }];
  var h = RC.solveHomography(quad, RC.dstCorners(280, 380));
  var hinv = RC.invertHomography(h);
  check('invert not null', hinv !== null);
  // H · H^-1 ≈ identity: mapping a point forward then back returns it
  var p = { x: 123, y: 234 };
  var fwd = RC.applyHomography(h, p);
  var back = RC.applyHomography(hinv, fwd);
  check('invert round-trip', ptNear(back, p.x, p.y, 1e-6));
})();

/* --------------------------------------------------- computeOutputSize */

(function () {
  // axis-aligned rectangle 200x400 → same size
  var q = [{ x: 0, y: 0 }, { x: 200, y: 0 }, { x: 200, y: 400 }, { x: 0, y: 400 }];
  var s = RC.computeOutputSize(q);
  check('output size rectangle', s.width === 200 && s.height === 400);

  // trapezoid: top 100, bottom 300 → width 200; left = sqrt(50²+200²),
  // right = sqrt(150²+200²) = 250 → height = round((206.16+250)/2) = 228
  var t = [{ x: 50, y: 0 }, { x: 150, y: 0 }, { x: 300, y: 200 }, { x: 0, y: 200 }];
  var s2 = RC.computeOutputSize(t);
  check('output size trapezoid averages', s2.width === 200 && s2.height === 228);

  // long edge capped at 1600, aspect preserved
  var big = [{ x: 0, y: 0 }, { x: 4000, y: 0 }, { x: 4000, y: 2000 }, { x: 0, y: 2000 }];
  var s3 = RC.computeOutputSize(big);
  check('output size capped at 1600', s3.width === 1600 && s3.height === 800);

  // degenerate tiny quad → at least 1px
  var tiny = [{ x: 0, y: 0 }, { x: 0, y: 0 }, { x: 0, y: 0 }, { x: 0, y: 0 }];
  var s4 = RC.computeOutputSize(tiny);
  check('output size minimum 1', s4.width >= 1 && s4.height >= 1);
})();

/* ----------------------------------------------------- sampleBilinear */

(function () {
  // 2x2 image: TL red, TR green, BL blue, BR white
  var data = new Uint8ClampedArray([
    255, 0, 0, 255, 0, 255, 0, 255,
    0, 0, 255, 255, 255, 255, 255, 255
  ]);
  var img = { data: data, width: 2, height: 2 };
  var c00 = RC.sampleBilinear(img, 0, 0);
  check('bilinear exact pixel', c00[0] === 255 && c00[1] === 0 && c00[2] === 0);
  var cCenter = RC.sampleBilinear(img, 0.5, 0.5);
  check('bilinear center blends all four',
    near(cCenter[0], 127.5, 0.01) && near(cCenter[1], 127.5, 0.01) && near(cCenter[2], 127.5, 0.01));
  var cHalf = RC.sampleBilinear(img, 0.5, 0);
  check('bilinear horizontal blend', near(cHalf[0], 127.5, 0.01) && near(cHalf[1], 127.5, 0.01) && near(cHalf[2], 0, 0.01));
  // out-of-bounds clamps to the edge
  var cOut = RC.sampleBilinear(img, -5, 99);
  check('bilinear clamps out-of-bounds', cOut[2] === 255 && cOut[0] === 0);
})();

/* ------------------------------------------------------- warpImageData */

(function () {
  // 4x4 image with a distinct color per pixel: r = x*60, g = y*60
  var W = 4, H = 4;
  var data = new Uint8ClampedArray(W * H * 4);
  for (var y = 0; y < H; y++) {
    for (var x = 0; x < W; x++) {
      var o = (y * W + x) * 4;
      data[o] = x * 60;
      data[o + 1] = y * 60;
      data[o + 2] = 0;
      data[o + 3] = 255;
    }
  }
  var img = { data: data, width: W, height: H };

  // identity warp (full-image quad → same size) reproduces the pixels
  var fullQuad = [{ x: 0, y: 0 }, { x: W, y: 0 }, { x: W, y: H }, { x: 0, y: H }];
  var out = RC.warpImageData(img, fullQuad, W, H);
  check('warp identity not null', out !== null);
  var same = out !== null && out.width === W && out.height === H;
  if (same) {
    for (var i = 0; i < W * H * 4; i++) {
      if (out.data[i] !== data[i]) { same = false; break; }
    }
  }
  check('warp identity reproduces pixels', same);

  // half-scale warp: the 4x4 image into a 2x2 output averages 2x2 blocks
  var out2 = RC.warpImageData(img, fullQuad, 2, 2);
  check('warp downscale not null', out2 !== null);
  if (out2) {
    // output pixel (0,0) center (0.5,0.5) → source continuous (1,1) →
    // sample at (0.5,0.5) in center convention = blend of pixels
    // (0,0),(1,0),(0,1),(1,1): r = (0+60+0+60)/4 = 30, g = 30
    var o0 = 0;
    check('warp downscale blends', near(out2.data[o0], 30, 1) && near(out2.data[o0 + 1], 30, 1));
  }

  // degenerate quad → null, no crash
  var col = [{ x: 0, y: 0 }, { x: 1, y: 1 }, { x: 2, y: 2 }, { x: 3, y: 3 }];
  var out3 = RC.warpImageData(img, col, 10, 10);
  check('warp degenerate → null', out3 === null);

  // perspective warp of a real-ish receipt quad produces the requested size
  var bigW = 800, bigH = 1200;
  var bigData = new Uint8ClampedArray(bigW * bigH * 4);
  for (var i2 = 0; i2 < bigData.length; i2 += 4) {
    bigData[i2] = 200; bigData[i2 + 1] = 200; bigData[i2 + 2] = 200; bigData[i2 + 3] = 255;
  }
  var bigImg = { data: bigData, width: bigW, height: bigH };
  var receiptQuad = [{ x: 100, y: 150 }, { x: 700, y: 120 }, { x: 720, y: 1100 }, { x: 80, y: 1130 }];
  var size = RC.computeOutputSize(receiptQuad);
  var out4 = RC.warpImageData(bigImg, receiptQuad, size.width, size.height);
  check('warp perspective size', out4 !== null && out4.width === size.width && out4.height === size.height);
  if (out4) {
    // the middle of the receipt is inside the quad → sampled (grey 200)
    var mid = (Math.floor(size.height / 2) * size.width + Math.floor(size.width / 2)) * 4;
    check('warp perspective interior sampled', near(out4.data[mid], 200, 2) && out4.data[mid + 3] === 255);
  }
})();

/* ------------------------------------------------------------- summary */

if (failures > 0) {
  console.error(failures + ' of ' + checks + ' checks FAILED');
  process.exit(1);
}
console.log('receipt-crop.test.js: all ' + checks + ' checks passed');
