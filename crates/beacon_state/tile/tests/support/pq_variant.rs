use silver_beacon_state_data::SpecConfig;
pub fn pq_config() -> SpecConfig {
    SpecConfig {
        gloas_fork_epoch: 0,
        heze_fork_epoch: 0,
        pq_fork_epoch: 0,
        ..SpecConfig::reference()
    }
}
