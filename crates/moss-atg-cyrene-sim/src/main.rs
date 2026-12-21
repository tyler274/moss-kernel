//! CLI entrypoint for the offline Cyrene ATG placement simulator, RAIDZ MDS
//! cut-rank verifier, and finite-dimensional certificate checker.

use moss_atg_cyrene_sim::cert::{build_certificate, verify_certificate};
use moss_atg_cyrene_sim::cyrene::{
    TREE_VERTICES, cyrene_distance_matrix, default_qwen_moe_workload, place_atg_meanwidth_cat0,
    place_pairwise_greedy, render_comparison_text, solve_cat0_barycenter,
};
use moss_atg_cyrene_sim::raidz_cut_rank::{
    build_raidz_generator, verify_generator_cut_rank, verify_moss_zfs_raidz_matches_cut_rank,
};
use moss_zfs::raidz::RaidzParity;

fn main() {
    let dist = cyrene_distance_matrix();
    let sites = default_qwen_moe_workload();
    let pw = place_pairwise_greedy(&sites, &dist);
    let atg = place_atg_meanwidth_cat0(&sites, &dist);
    print!("{}", render_comparison_text(&sites, &pw, &atg));

    let mut weights = [0u64; TREE_VERTICES];
    for (i, s) in sites.iter().enumerate() {
        weights[atg.assignments[i].idx()] += s.traffic_weight;
    }
    let (bary, fvar) = solve_cat0_barycenter(&weights, &dist);
    let distinct = atg.assignments[8] != atg.assignments[9];
    let cert = build_certificate(&atg, weights, bary, fvar, distinct);
    verify_certificate(&cert).expect("generated Cyrene certificate must verify");

    let g1 = build_raidz_generator(3, RaidzParity::Raidz1);
    let r1 = verify_generator_cut_rank(&g1, 3);
    let g2 = build_raidz_generator(2, RaidzParity::Raidz2);
    let r2 = verify_generator_cut_rank(&g2, 2);
    let x1 = verify_moss_zfs_raidz_matches_cut_rank(RaidzParity::Raidz1, [0x41, 0x54, 0x47])
        .expect("RAIDZ1 cross-check");
    let x2 = verify_moss_zfs_raidz_matches_cut_rank(RaidzParity::Raidz2, [0xC9, 0xE7])
        .expect("RAIDZ2 cross-check");

    println!(
        "RAIDZ1(k=3,p=1): subsets={} mds={} submod={} moss_zfs_checked={}",
        r1.subsets_checked, r1.mds_holds, r1.submodular_holds, x1
    );
    println!(
        "RAIDZ2(k=2,p=2): subsets={} mds={} submod={} moss_zfs_checked={}",
        r2.subsets_checked, r2.mds_holds, r2.submodular_holds, x2
    );
    println!(
        "Certificate: OK (bary=({}, {}, +{}ns), var={}, mean_width_q10={})",
        bary.edge_u, bary.edge_v, bary.offset_ns, fvar, cert.mean_width_q10
    );
}
