use daredevil::simulate::{run_agent_storm, run_canary_recon, run_prompt_injection};

#[tokio::test]
async fn e2e_simulate_canary_recon_and_revert() {
    run_canary_recon().await.unwrap();
}

#[tokio::test]
async fn e2e_simulate_prompt_injection_blocked_by_policy() {
    run_prompt_injection().await.unwrap();
}

#[tokio::test]
async fn e2e_simulate_agent_storm_coalesces_to_single_dispatch() {
    run_agent_storm().await.unwrap();
}
