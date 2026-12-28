//! Hxfs per-volume quota accounting.
//!
//! Hxfs quotas are capability/volume policy, not Unix user/group policy. Stage I
//! tracks the two quotas selected in the design: physical bytes and object count.

/// Quota limits for one virtual volume.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VolumeQuota {
    /// Maximum physical bytes. `0` means unlimited.
    pub max_physical_bytes: u64,
    /// Maximum object count. `0` means unlimited.
    pub max_objects: u64,
}

impl VolumeQuota {
    /// Unlimited quota.
    pub const fn unlimited() -> Self {
        Self {
            max_physical_bytes: 0,
            max_objects: 0,
        }
    }
}

/// Current volume usage.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VolumeUsage {
    /// Allocated physical bytes.
    pub physical_bytes: u64,
    /// Object count.
    pub objects: u64,
}

/// Quota admission error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaError {
    /// Physical byte limit would be exceeded.
    PhysicalBytes,
    /// Object-count limit would be exceeded.
    Objects,
    /// Arithmetic overflow.
    Overflow,
}

/// Check whether `delta` can be applied to `usage` under `quota`.
pub fn check_quota(
    quota: VolumeQuota,
    usage: VolumeUsage,
    delta: VolumeUsage,
) -> Result<VolumeUsage, QuotaError> {
    let physical = usage
        .physical_bytes
        .checked_add(delta.physical_bytes)
        .ok_or(QuotaError::Overflow)?;
    let objects = usage
        .objects
        .checked_add(delta.objects)
        .ok_or(QuotaError::Overflow)?;
    if quota.max_physical_bytes != 0 && physical > quota.max_physical_bytes {
        return Err(QuotaError::PhysicalBytes);
    }
    if quota.max_objects != 0 && objects > quota.max_objects {
        return Err(QuotaError::Objects);
    }
    Ok(VolumeUsage {
        physical_bytes: physical,
        objects,
    })
}

/// Release usage, saturating at zero.
pub const fn release_usage(usage: VolumeUsage, delta: VolumeUsage) -> VolumeUsage {
    VolumeUsage {
        physical_bytes: usage.physical_bytes.saturating_sub(delta.physical_bytes),
        objects: usage.objects.saturating_sub(delta.objects),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_admits_within_limits() {
        let quota = VolumeQuota {
            max_physical_bytes: 4096,
            max_objects: 2,
        };
        assert_eq!(
            check_quota(
                quota,
                VolumeUsage {
                    physical_bytes: 1024,
                    objects: 1,
                },
                VolumeUsage {
                    physical_bytes: 1024,
                    objects: 1,
                },
            ),
            Ok(VolumeUsage {
                physical_bytes: 2048,
                objects: 2,
            })
        );
    }

    #[test]
    fn quota_rejects_physical_and_objects() {
        let quota = VolumeQuota {
            max_physical_bytes: 100,
            max_objects: 1,
        };
        assert_eq!(
            check_quota(
                quota,
                VolumeUsage::default(),
                VolumeUsage {
                    physical_bytes: 101,
                    objects: 0,
                },
            ),
            Err(QuotaError::PhysicalBytes)
        );
        assert_eq!(
            check_quota(
                quota,
                VolumeUsage::default(),
                VolumeUsage {
                    physical_bytes: 0,
                    objects: 2,
                },
            ),
            Err(QuotaError::Objects)
        );
    }

    #[test]
    fn release_saturates() {
        assert_eq!(
            release_usage(
                VolumeUsage {
                    physical_bytes: 1,
                    objects: 1,
                },
                VolumeUsage {
                    physical_bytes: 2,
                    objects: 2,
                },
            ),
            VolumeUsage::default()
        );
    }

    // Production-gate quota coverage: each test pins one admission
    // contract from the production gate (`docs/PRODUCTION_ROADMAP.md`, Track C.4).
    //
    //   O1 feat(hxfs): persist quota tree descriptors
    //   O2 feat(hxfs): enforce physical-byte quota in allocator path
    //   O3 feat(hxfs): enforce object-count quota in object creation path
    //   O4 test(hxfs): add quota persistence and rollback tests
    //
    // The check_quota function is the only enforcement point today;
    // the tests below pin its boundary behavior so the future
    // write-path integration cannot regress them.

    #[test]
    fn unlimited_quota_accepts_any_usage() {
        // max=0 in either field means "unlimited" per the design.
        // Both the per-volume and the all-zero sentinel must admit
        // any finite usage without overflow.
        let quota = VolumeQuota::unlimited();
        assert_eq!(
            check_quota(
                quota,
                VolumeUsage::default(),
                VolumeUsage {
                    physical_bytes: u64::MAX / 2,
                    objects: u64::MAX / 2,
                },
            ),
            Ok(VolumeUsage {
                physical_bytes: u64::MAX / 2,
                objects: u64::MAX / 2,
            })
        );
    }

    #[test]
    fn physical_quota_admits_exactly_at_limit() {
        // usage + delta == limit is the boundary case. The check is
        // `physical > limit` (strict), so exactly at the limit is
        // admitted. This matters for fixed-size allocations that
        // charge the full limit on the first call.
        let quota = VolumeQuota {
            max_physical_bytes: 100,
            max_objects: 0,
        };
        assert_eq!(
            check_quota(
                quota,
                VolumeUsage {
                    physical_bytes: 50,
                    objects: 0,
                },
                VolumeUsage {
                    physical_bytes: 50,
                    objects: 0,
                },
            ),
            Ok(VolumeUsage {
                physical_bytes: 100,
                objects: 0,
            })
        );
    }

    #[test]
    fn physical_quota_rejects_one_byte_over_limit() {
        // Strict-greater semantics: 101 > 100, rejected.
        let quota = VolumeQuota {
            max_physical_bytes: 100,
            max_objects: 0,
        };
        assert_eq!(
            check_quota(
                quota,
                VolumeUsage::default(),
                VolumeUsage {
                    physical_bytes: 101,
                    objects: 0,
                },
            ),
            Err(QuotaError::PhysicalBytes)
        );
    }

    #[test]
    fn object_quota_admits_exactly_at_limit() {
        // Same boundary semantics for the object counter.
        let quota = VolumeQuota {
            max_physical_bytes: 0,
            max_objects: 3,
        };
        assert_eq!(
            check_quota(
                quota,
                VolumeUsage {
                    physical_bytes: 0,
                    objects: 2,
                },
                VolumeUsage {
                    physical_bytes: 0,
                    objects: 1,
                },
            ),
            Ok(VolumeUsage {
                physical_bytes: 0,
                objects: 3,
            })
        );
    }

    #[test]
    fn object_quota_rejects_one_object_over_limit() {
        let quota = VolumeQuota {
            max_physical_bytes: 0,
            max_objects: 3,
        };
        assert_eq!(
            check_quota(
                quota,
                VolumeUsage::default(),
                VolumeUsage {
                    physical_bytes: 0,
                    objects: 4,
                },
            ),
            Err(QuotaError::Objects)
        );
    }

    #[test]
    fn physical_check_runs_before_object_check() {
        // When both quotas are exceeded on the same delta, the
        // physical-bytes error must win. The write-path
        // integration relies on this order so it can charge
        // physical first and back out the object increment on
        // a clean error path.
        let quota = VolumeQuota {
            max_physical_bytes: 100,
            max_objects: 1,
        };
        assert_eq!(
            check_quota(
                quota,
                VolumeUsage::default(),
                VolumeUsage {
                    physical_bytes: 200,
                    objects: 5,
                },
            ),
            Err(QuotaError::PhysicalBytes)
        );
    }

    #[test]
    fn physical_overflow_surfaces_overflow_not_physical_bytes() {
        // An overflow on the physical counter is a different class
        // of failure from a quota breach. The write path must
        // treat it as an admission error and abort the
        // transaction, not as a quota violation that the caller
        // might try to retry.
        let quota = VolumeQuota {
            max_physical_bytes: u64::MAX,
            max_objects: 0,
        };
        assert_eq!(
            check_quota(
                quota,
                VolumeUsage {
                    physical_bytes: u64::MAX,
                    objects: 0,
                },
                VolumeUsage {
                    physical_bytes: 1,
                    objects: 0,
                },
            ),
            Err(QuotaError::Overflow)
        );
    }

    #[test]
    fn object_overflow_surfaces_overflow_not_objects() {
        let quota = VolumeQuota {
            max_physical_bytes: 0,
            max_objects: u64::MAX,
        };
        assert_eq!(
            check_quota(
                quota,
                VolumeUsage {
                    physical_bytes: 0,
                    objects: u64::MAX,
                },
                VolumeUsage {
                    physical_bytes: 0,
                    objects: 1,
                },
            ),
            Err(QuotaError::Overflow)
        );
    }

    #[test]
    fn charge_release_charge_round_trip() {
        // Charge 50 bytes, release them, charge 50 again. The
        // second charge must succeed because usage is back to
        // zero; this is the path the write path takes on
        // allocate-then-rollback.
        let quota = VolumeQuota {
            max_physical_bytes: 100,
            max_objects: 0,
        };
        let after_first = match check_quota(
            quota,
            VolumeUsage::default(),
            VolumeUsage {
                physical_bytes: 50,
                objects: 0,
            },
        ) {
            Ok(value) => value,
            Err(error) => {
                assert!(false, "first charge failed: {error:?}");
                return;
            }
        };
        let after_release = release_usage(
            after_first,
            VolumeUsage {
                physical_bytes: 50,
                objects: 0,
            },
        );
        assert_eq!(after_release, VolumeUsage::default());
        let after_second = check_quota(
            quota,
            after_release,
            VolumeUsage {
                physical_bytes: 50,
                objects: 0,
            },
        );
        assert_eq!(
            after_second,
            Ok(VolumeUsage {
                physical_bytes: 50,
                objects: 0,
            })
        );
    }

    #[test]
    fn zero_delta_is_a_no_op() {
        // A delta of zero is admitted for any usage up to the
        // limit. This is the path a no-op write takes (e.g. an
        // idempotent retry that finds the same state).
        let quota = VolumeQuota {
            max_physical_bytes: 100,
            max_objects: 5,
        };
        assert_eq!(
            check_quota(quota, VolumeUsage::default(), VolumeUsage::default()),
            Ok(VolumeUsage::default())
        );
    }

    #[test]
    fn release_never_becomes_negative() {
        // release_usage must saturate at zero, not wrap, so the
        // post-release charge cannot see a phantom usage.
        let after = release_usage(
            VolumeUsage::default(),
            VolumeUsage {
                physical_bytes: 1,
                objects: 1,
            },
        );
        assert_eq!(after, VolumeUsage::default());
    }
}

/// Entry tracked inside a zero-heap [`CrossVolumeQuotaPool`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PoolQuotaEntry {
    /// Virtual volume identifier.
    pub volume_id: u64,
    /// Hard quota limits (`0` = unlimited).
    pub quota: VolumeQuota,
    /// Current usage snapshot.
    pub usage: VolumeUsage,
}

/// Errors returned by [`CrossVolumeQuotaPool`] coordination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuotaPoolError {
    /// Fixed pool capacity reached.
    PoolFull,
    /// Volume already registered.
    AlreadyExists,
    /// Referenced volume is not registered.
    NotFound,
    /// Transfer would push source limit below its current usage or underflow.
    InsufficientLimit,
    /// Arithmetic overflow.
    Overflow,
    /// Source and destination volume IDs match.
    SameVolume,
}

/// Zero-heap coordinator for cross-volume quota limits and atomic pool transfers.
pub struct CrossVolumeQuotaPool<const N: usize> {
    entries: [Option<PoolQuotaEntry>; N],
}

impl<const N: usize> Default for CrossVolumeQuotaPool<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> CrossVolumeQuotaPool<N> {
    /// Create an empty fixed-capacity quota pool.
    pub const fn new() -> Self {
        Self {
            entries: [const { None }; N],
        }
    }

    fn find_index(&self, volume_id: u64) -> Option<usize> {
        let mut i = 0usize;
        while i < N {
            if let Some(entry) = self.entries[i] {
                if entry.volume_id == volume_id {
                    return Some(i);
                }
            }
            i += 1;
        }
        None
    }

    /// Register a volume in the pool (fails closed on duplicate or full pool).
    pub fn register(
        &mut self,
        volume_id: u64,
        quota: VolumeQuota,
        usage: VolumeUsage,
    ) -> Result<(), QuotaPoolError> {
        if self.find_index(volume_id).is_some() {
            return Err(QuotaPoolError::AlreadyExists);
        }
        let mut i = 0usize;
        while i < N {
            if self.entries[i].is_none() {
                self.entries[i] = Some(PoolQuotaEntry {
                    volume_id,
                    quota,
                    usage,
                });
                return Ok(());
            }
            i += 1;
        }
        Err(QuotaPoolError::PoolFull)
    }

    /// Look up a volume's quota and usage entry.
    pub fn get(&self, volume_id: u64) -> Option<PoolQuotaEntry> {
        let idx = self.find_index(volume_id)?;
        self.entries[idx]
    }

    /// Update limits for a registered volume (rejecting limits below current usage
    /// when non-zero).
    pub fn set_limits(&mut self, volume_id: u64, quota: VolumeQuota) -> Result<(), QuotaPoolError> {
        let idx = self.find_index(volume_id).ok_or(QuotaPoolError::NotFound)?;
        let Some(entry) = self.entries[idx].as_mut() else {
            return Err(QuotaPoolError::NotFound);
        };
        if quota.max_physical_bytes != 0 && quota.max_physical_bytes < entry.usage.physical_bytes {
            return Err(QuotaPoolError::InsufficientLimit);
        }
        if quota.max_objects != 0 && quota.max_objects < entry.usage.objects {
            return Err(QuotaPoolError::InsufficientLimit);
        }
        entry.quota = quota;
        Ok(())
    }

    /// Atomically move `bytes` and `objects` of quota budget from `src_volume_id`
    /// to `dst_volume_id`, preserving the pool total with full rollback on error.
    pub fn transfer_quota(
        &mut self,
        src_volume_id: u64,
        dst_volume_id: u64,
        bytes: u64,
        objects: u64,
    ) -> Result<(), QuotaPoolError> {
        if src_volume_id == dst_volume_id {
            return Err(QuotaPoolError::SameVolume);
        }
        let src_i = self
            .find_index(src_volume_id)
            .ok_or(QuotaPoolError::NotFound)?;
        let dst_i = self
            .find_index(dst_volume_id)
            .ok_or(QuotaPoolError::NotFound)?;
        let (Some(src), Some(dst)) = (self.entries[src_i], self.entries[dst_i]) else {
            return Err(QuotaPoolError::NotFound);
        };
        let new_src_bytes = if bytes == 0 {
            src.quota.max_physical_bytes
        } else if src.quota.max_physical_bytes == 0 {
            return Err(QuotaPoolError::InsufficientLimit);
        } else {
            let rem = src
                .quota
                .max_physical_bytes
                .checked_sub(bytes)
                .ok_or(QuotaPoolError::InsufficientLimit)?;
            if rem < src.usage.physical_bytes {
                return Err(QuotaPoolError::InsufficientLimit);
            }
            rem
        };
        let new_dst_bytes = if bytes == 0 {
            dst.quota.max_physical_bytes
        } else if dst.quota.max_physical_bytes == 0 {
            return Err(QuotaPoolError::InsufficientLimit);
        } else {
            dst.quota
                .max_physical_bytes
                .checked_add(bytes)
                .ok_or(QuotaPoolError::Overflow)?
        };
        let new_src_objs = if objects == 0 {
            src.quota.max_objects
        } else if src.quota.max_objects == 0 {
            return Err(QuotaPoolError::InsufficientLimit);
        } else {
            let rem = src
                .quota
                .max_objects
                .checked_sub(objects)
                .ok_or(QuotaPoolError::InsufficientLimit)?;
            if rem < src.usage.objects {
                return Err(QuotaPoolError::InsufficientLimit);
            }
            rem
        };
        let new_dst_objs = if objects == 0 {
            dst.quota.max_objects
        } else if dst.quota.max_objects == 0 {
            return Err(QuotaPoolError::InsufficientLimit);
        } else {
            dst.quota
                .max_objects
                .checked_add(objects)
                .ok_or(QuotaPoolError::Overflow)?
        };
        // Commit both sides only after every invariant check has succeeded.
        self.entries[src_i] = Some(PoolQuotaEntry {
            quota: VolumeQuota {
                max_physical_bytes: new_src_bytes,
                max_objects: new_src_objs,
            },
            ..src
        });
        self.entries[dst_i] = Some(PoolQuotaEntry {
            quota: VolumeQuota {
                max_physical_bytes: new_dst_bytes,
                max_objects: new_dst_objs,
            },
            ..dst
        });
        Ok(())
    }

    /// Sum of finite physical-byte limits across all registered volumes.
    pub fn total_bytes_limit(&self) -> u64 {
        let mut total = 0u64;
        for entry in self.entries.iter().flatten() {
            total = total.saturating_add(entry.quota.max_physical_bytes);
        }
        total
    }
}

#[cfg(test)]
mod pool_tests {
    use super::*;

    #[test]
    fn cross_volume_quota_transfer_is_atomic_and_preserves_total() -> Result<(), QuotaPoolError> {
        let mut pool = CrossVolumeQuotaPool::<4>::new();
        pool.register(
            1,
            VolumeQuota {
                max_physical_bytes: 8192,
                max_objects: 10,
            },
            VolumeUsage {
                physical_bytes: 4096,
                objects: 2,
            },
        )?;
        pool.register(
            2,
            VolumeQuota {
                max_physical_bytes: 4096,
                max_objects: 5,
            },
            VolumeUsage {
                physical_bytes: 1024,
                objects: 1,
            },
        )?;
        let before = pool.total_bytes_limit();
        // Trying to drain below src usage must fail with zero mutation.
        assert_eq!(
            pool.transfer_quota(1, 2, 5000, 0),
            Err(QuotaPoolError::InsufficientLimit)
        );
        assert_eq!(pool.get(1).map(|e| e.quota.max_physical_bytes), Some(8192));
        // Valid atomic transfer preserves the pool total.
        pool.transfer_quota(1, 2, 2048, 3)?;
        assert_eq!(pool.total_bytes_limit(), before);
        assert_eq!(pool.get(1).map(|e| e.quota.max_physical_bytes), Some(6144));
        assert_eq!(pool.get(2).map(|e| e.quota.max_physical_bytes), Some(6144));
        assert_eq!(pool.get(1).map(|e| e.quota.max_objects), Some(7));
        assert_eq!(pool.get(2).map(|e| e.quota.max_objects), Some(8));
        Ok(())
    }
}
