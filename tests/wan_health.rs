use routeros::wan::health::{Health, Monitor};

#[test]
fn wan_health_requires_consecutive_current_rounds() {
    let mut m = Monitor::new(7);
    for (round, replies, expected) in [
        (1, 3, Health::Unknown),
        (2, 3, Health::Healthy),
        (3, 0, Health::Healthy),
        (4, 0, Health::Healthy),
        (5, 0, Health::Down),
        (6, 2, Health::Down),
        (7, 1, Health::Down),
        (8, 2, Health::Down),
        (9, 2, Health::Healthy),
    ] {
        let sample = std::array::from_fn(|i| i < replies);
        assert!(m.finish(7, round, sample));
        assert_eq!(m.health, expected);
        assert!(!m.finish(7, round, [false; 3]));
        assert!(!m.finish(6, round + 1, [false; 3]));
    }
}
