//! The few f64 functions the decoders need, which `core` doesn't provide without std.
//! Written to give the same results as std's on the values they're used for (the host
//! checker builds with these too, so both agree by construction).

pub trait F64Ext {
    fn floor_(self) -> f64;
    fn round_(self) -> f64;
    fn powi_(self, n: i32) -> f64;
    fn sqrt_(self) -> f64;
}

impl F64Ext for f64 {
    fn floor_(self) -> f64 {
        if !self.is_finite() || self.abs() >= 4_503_599_627_370_496.0 {
            return self;
        }
        let t = self as i64 as f64;
        if t > self {
            t - 1.0
        } else {
            t
        }
    }
    /// Half away from zero, like std's `round`.
    fn round_(self) -> f64 {
        if self >= 0.0 {
            let f = self.floor_();
            if self - f >= 0.5 {
                f + 1.0
            } else {
                f
            }
        } else {
            -(-self).round_()
        }
    }
    fn powi_(self, n: i32) -> f64 {
        let mut r = 1.0;
        let mut b = if n < 0 { 1.0 / self } else { self };
        let mut e = n.unsigned_abs();
        while e > 0 {
            if e & 1 == 1 {
                r *= b;
            }
            b *= b;
            e >>= 1;
        }
        r
    }
    fn sqrt_(self) -> f64 {
        if self <= 0.0 || !self.is_finite() {
            return if self == 0.0 { 0.0 } else if self > 0.0 { self } else { f64::NAN };
        }
        // A bit-level first guess, then Newton steps (converges to within an ulp).
        let mut x = f64::from_bits((self.to_bits() >> 1) + (1023u64 << 51));
        for _ in 0..6 {
            x = 0.5 * (x + self / x);
        }
        x
    }
}
