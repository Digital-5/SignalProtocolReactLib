/**
 * Fixed independent Ristretto255 generator bases for the Private Group System.
 * Derived deterministically via hashToGroup("D5_PG_GEN_V1", utf8(name)) so
 * TypeScript and Java share byte-identical parameters.
 */

import {POINT_BASE, hashToGroup, type RistrettoPoint} from './ristretto.js';

const TEXT_ENCODER = new TextEncoder();
const GEN_LABEL = 'D5_PG_GEN_V1';

function gen(name: string): RistrettoPoint {
    return hashToGroup(GEN_LABEL, TEXT_ENCODER.encode(name));
}

export interface GroupSystemGenerators {
    readonly G: RistrettoPoint;
    readonly G_w: RistrettoPoint;
    readonly G_w_prime: RistrettoPoint;
    readonly G_x0: RistrettoPoint;
    readonly G_x1: RistrettoPoint;
    /** 1-indexed (index 0 unused; 1..7 active). */
    readonly G_y: ReadonlyArray<RistrettoPoint>;
    /** 1-indexed (index 0 unused; 1..7 active). */
    readonly G_m: ReadonlyArray<RistrettoPoint>;
    readonly G_V: RistrettoPoint;
    readonly G_a: RistrettoPoint;
    readonly G_a0: RistrettoPoint;
    readonly G_a1: RistrettoPoint;
    readonly G_ba: RistrettoPoint;
    readonly G_bb: RistrettoPoint;
    readonly G_b0: RistrettoPoint;
    readonly G_b1: RistrettoPoint;
    readonly H1: RistrettoPoint;
    readonly H2: RistrettoPoint;
    readonly H3: RistrettoPoint;
}

let cached: GroupSystemGenerators | null = null;

export function getGenerators(): GroupSystemGenerators {
    if (cached) {
        return cached;
    }
    cached = {
        G: POINT_BASE,
        G_w: gen('Gw'),
        G_w_prime: gen('Gw_prime'),
        G_x0: gen('Gx0'),
        G_x1: gen('Gx1'),
        G_y: [
            POINT_BASE,
            gen('Gy1'),
            gen('Gy2'),
            gen('Gy3'),
            gen('Gy4'),
            gen('Gy5'),
            gen('Gy6'),
            gen('Gy7'),
        ],
        G_m: [
            POINT_BASE,
            gen('Gm1'),
            gen('Gm2'),
            gen('Gm3'),
            gen('Gm4'),
            gen('Gm5'),
            gen('Gm6'),
            gen('Gm7'),
        ],
        G_V: gen('GV'),
        G_a: gen('Ga'),
        G_a0: gen('Ga0'),
        G_a1: gen('Ga1'),
        G_ba: gen('Gba'),
        G_bb: gen('Gbb'),
        G_b0: gen('Gb0'),
        G_b1: gen('Gb1'),
        H1: gen('H1'),
        H2: gen('H2'),
        H3: gen('H3'),
    };
    return cached;
}
