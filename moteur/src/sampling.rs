//! Choix des blocs lus dans un grand fichier : un par tranche, au hasard mais toujours les mêmes
//! pour une taille donnée, afin que « avant » et « après » soient comparables.
//!
//! Reproduit exactement `numpy.random.default_rng(taille).integers(...)` : les deux moteurs lisent
//! les mêmes blocs, donc les mesures publiées avec la version Python valent aussi pour celle-ci.

pub const BLOCK: u64 = 4096;
pub const N_BLOCKS: u64 = 32;

/// PCG64 (XSL-RR 128/64) initialisé comme le fait NumPy.
struct Pcg64 {
    state: u128,
    inc: u128,
    spare: Option<u32>,
}

const PCG_MULT: u128 = 0x2360_ED05_1FC6_5DA4_4385_DF64_9FCC_F645;

/// `SeedSequence(entropie).generate_state(4, uint64)`
fn seed_sequence(entropy: u64) -> [u64; 4] {
    const MULT_A: u32 = 0x931e_8875;
    const MULT_B: u32 = 0x58f3_8ded;
    let mut hash = 0x43b0_d7e5_u32;
    let mut hashmix = |v: u32| {
        let mut v = v ^ hash;
        hash = hash.wrapping_mul(MULT_A);
        v = v.wrapping_mul(hash);
        v ^ (v >> 16)
    };
    let mut pool = [entropy as u32, (entropy >> 32) as u32, 0, 0].map(&mut hashmix);
    for src in 0..4 {
        for dst in 0..4 {
            if src != dst {
                let h = hashmix(pool[src]);
                let r = 0xca01_f9dd_u32.wrapping_mul(pool[dst]).wrapping_sub(0x4973_f715_u32.wrapping_mul(h));
                pool[dst] = r ^ (r >> 16);
            }
        }
    }
    let mut hash = 0x8b51_f9dd_u32;
    let words: [u32; 8] = std::array::from_fn(|i| {
        let mut v = pool[i % 4] ^ hash;
        hash = hash.wrapping_mul(MULT_B);
        v = v.wrapping_mul(hash);
        v ^ (v >> 16)
    });
    std::array::from_fn(|i| u64::from(words[2 * i]) | (u64::from(words[2 * i + 1]) << 32))
}

impl Pcg64 {
    fn new(seed: u64) -> Self {
        let s = seed_sequence(seed);
        let wide = |hi: u64, lo: u64| (u128::from(hi) << 64) | u128::from(lo);
        let mut g = Pcg64 { state: 0, inc: (wide(s[2], s[3]) << 1) | 1, spare: None };
        g.step();
        g.state = g.state.wrapping_add(wide(s[0], s[1]));
        g.step();
        g
    }

    fn step(&mut self) {
        self.state = self.state.wrapping_mul(PCG_MULT).wrapping_add(self.inc);
    }

    fn next_u32(&mut self) -> u32 {
        if let Some(v) = self.spare.take() {
            return v;
        }
        self.step();
        let x = ((self.state >> 64) as u64 ^ self.state as u64).rotate_right((self.state >> 122) as u32);
        self.spare = Some((x >> 32) as u32);
        x as u32
    }

    /// Entier dans `0..n` (méthode de Lemire), `n` tenant sur 32 bits.
    fn below(&mut self, n: u64) -> u64 {
        let n = n.min(u64::from(u32::MAX));
        if n <= 1 {
            return 0;
        }
        let mut m = u64::from(self.next_u32()) * n;
        if (m & 0xFFFF_FFFF) < n {
            let threshold = ((1u64 << 32) - n) % n;
            while (m & 0xFFFF_FFFF) < threshold {
                m = u64::from(self.next_u32()) * n;
            }
        }
        m >> 32
    }
}

/// Positions des blocs à lire. N'a de sens que si `size > N_BLOCKS * BLOCK`.
pub fn offsets(size: u64) -> Vec<u64> {
    let blocks = size / BLOCK;
    let edge = |i: u64| (u128::from(i) * u128::from(blocks) / u128::from(N_BLOCKS)) as u64;
    let mut rng = Pcg64::new(size);
    let mut out: Vec<u64> =
        (0..N_BLOCKS).map(|i| (edge(i) + rng.below((edge(i + 1) - edge(i)).max(1))) * BLOCK).collect();
    out[0] = 0; // l'en-tête est toujours lu
    out
}
