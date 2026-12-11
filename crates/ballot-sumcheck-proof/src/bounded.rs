//! postcard decoding under a memory budget. A wire byte can stand for far more memory than one
//! byte (an empty vector is 1 byte on the wire and 24 in memory), so the decoder charges every
//! sequence's in-memory size to the budget before its first element is built
//! (SPEC.md "Untrusted input").

use core::cell::Cell;
use core::fmt;
use core::mem::size_of;

use serde::de::{
    self, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor,
};

/// Charged per heap allocation on top of its contents: the allocator's header and rounding.
const ALLOC_OVERHEAD: usize = 32;

#[derive(Debug)]
pub enum BoundedError {
    /// The value would need more memory than the budget.
    Budget,
    Postcard(postcard::Error),
}

/// [`postcard::take_from_bytes`] that refuses, before building it, any value whose vectors,
/// maps and strings together need more than `budget` bytes of memory. Returns the value, the
/// remaining bytes and the bytes charged.
pub fn take_from_bytes<'a, T: de::Deserialize<'a>>(
    bytes: &'a [u8],
    budget: usize,
) -> Result<(T, &'a [u8], usize), BoundedError> {
    let b = Budget {
        left: Cell::new(budget),
        exceeded: Cell::new(false),
    };
    b.charge::<postcard::Error>(size_of::<T>())
        .map_err(|_| BoundedError::Budget)?;
    let mut de = postcard::Deserializer::from_bytes(bytes);
    let value = T::deserialize(Bounded {
        de: &mut de,
        budget: &b,
    });
    match value {
        Ok(v) => {
            let rest = de.finalize().map_err(BoundedError::Postcard)?;
            Ok((v, rest, budget - b.left.get()))
        }
        // A type's own checks may turn the budget error into another custom error.
        Err(_) if b.exceeded.get() => Err(BoundedError::Budget),
        Err(e) => Err(BoundedError::Postcard(e)),
    }
}

struct Budget {
    left: Cell<usize>,
    exceeded: Cell<bool>,
}

impl Budget {
    fn charge<E: de::Error>(&self, n: usize) -> Result<(), E> {
        match self.left.get().checked_sub(n) {
            Some(left) => {
                self.left.set(left);
                Ok(())
            }
            None => {
                self.exceeded.set(true);
                Err(E::custom("over the decode memory budget"))
            }
        }
    }

    /// A string or byte buffer the visitor may copy to the heap.
    fn charge_bytes<E: de::Error>(&self, len: usize) -> Result<(), E> {
        self.charge(len.saturating_add(ALLOC_OVERHEAD))
    }
}

/// Wraps every deserializer handed to a visitor, so nested sequences are charged too.
struct Bounded<'b, D> {
    de: D,
    budget: &'b Budget,
}

impl<'b, D> Bounded<'b, D> {
    fn visit<V>(&self, v: V, seq: bool) -> Visit<'b, V> {
        Visit {
            v,
            budget: self.budget,
            seq,
        }
    }
}

macro_rules! forward_deserialize {
    ($($m:ident)*) => {$(
        fn $m<V: Visitor<'de>>(self, v: V) -> Result<V::Value, D::Error> {
            let v = self.visit(v, false);
            self.de.$m(v)
        }
    )*};
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for Bounded<'_, D> {
    type Error = D::Error;

    forward_deserialize! {
        deserialize_any deserialize_bool deserialize_i8 deserialize_i16 deserialize_i32
        deserialize_i64 deserialize_i128 deserialize_u8 deserialize_u16 deserialize_u32
        deserialize_u64 deserialize_u128 deserialize_f32 deserialize_f64 deserialize_char
        deserialize_str deserialize_string deserialize_bytes deserialize_byte_buf
        deserialize_option deserialize_unit deserialize_map deserialize_identifier
        deserialize_ignored_any
    }

    fn deserialize_seq<V: Visitor<'de>>(self, v: V) -> Result<V::Value, D::Error> {
        let v = self.visit(v, true);
        self.de.deserialize_seq(v)
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        v: V,
    ) -> Result<V::Value, D::Error> {
        let v = self.visit(v, false);
        self.de.deserialize_unit_struct(name, v)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        v: V,
    ) -> Result<V::Value, D::Error> {
        let v = self.visit(v, false);
        self.de.deserialize_newtype_struct(name, v)
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, v: V) -> Result<V::Value, D::Error> {
        let v = self.visit(v, false);
        self.de.deserialize_tuple(len, v)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        v: V,
    ) -> Result<V::Value, D::Error> {
        let v = self.visit(v, false);
        self.de.deserialize_tuple_struct(name, len, v)
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, D::Error> {
        let v = self.visit(v, false);
        self.de.deserialize_struct(name, fields, v)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, D::Error> {
        let v = self.visit(v, false);
        self.de.deserialize_enum(name, variants, v)
    }

    fn is_human_readable(&self) -> bool {
        self.de.is_human_readable()
    }
}

/// `seq`: the visitor was asked for a sequence (a vector), not a tuple or struct, whose fields
/// sit inline in memory already charged.
struct Visit<'b, V> {
    v: V,
    budget: &'b Budget,
    seq: bool,
}

macro_rules! forward_visit {
    ($($m:ident($t:ty))*) => {$(
        fn $m<E: de::Error>(self, x: $t) -> Result<V::Value, E> {
            self.v.$m(x)
        }
    )*};
}

impl<'de, V: Visitor<'de>> Visitor<'de> for Visit<'_, V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.v.expecting(f)
    }

    forward_visit! {
        visit_bool(bool) visit_i8(i8) visit_i16(i16) visit_i32(i32) visit_i64(i64)
        visit_i128(i128) visit_u8(u8) visit_u16(u16) visit_u32(u32) visit_u64(u64)
        visit_u128(u128) visit_f32(f32) visit_f64(f64) visit_char(char)
    }

    fn visit_str<E: de::Error>(self, x: &str) -> Result<V::Value, E> {
        self.budget.charge_bytes(x.len())?;
        self.v.visit_str(x)
    }

    fn visit_borrowed_str<E: de::Error>(self, x: &'de str) -> Result<V::Value, E> {
        self.budget.charge_bytes(x.len())?;
        self.v.visit_borrowed_str(x)
    }

    fn visit_string<E: de::Error>(self, x: String) -> Result<V::Value, E> {
        self.budget.charge_bytes(x.len())?;
        self.v.visit_string(x)
    }

    fn visit_bytes<E: de::Error>(self, x: &[u8]) -> Result<V::Value, E> {
        self.budget.charge_bytes(x.len())?;
        self.v.visit_bytes(x)
    }

    fn visit_borrowed_bytes<E: de::Error>(self, x: &'de [u8]) -> Result<V::Value, E> {
        self.budget.charge_bytes(x.len())?;
        self.v.visit_borrowed_bytes(x)
    }

    fn visit_byte_buf<E: de::Error>(self, x: Vec<u8>) -> Result<V::Value, E> {
        self.budget.charge_bytes(x.len())?;
        self.v.visit_byte_buf(x)
    }

    fn visit_none<E: de::Error>(self) -> Result<V::Value, E> {
        self.v.visit_none()
    }

    fn visit_some<D: Deserializer<'de>>(self, de: D) -> Result<V::Value, D::Error> {
        let budget = self.budget;
        self.v.visit_some(Bounded { de, budget })
    }

    fn visit_unit<E: de::Error>(self) -> Result<V::Value, E> {
        self.v.visit_unit()
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(self, de: D) -> Result<V::Value, D::Error> {
        let budget = self.budget;
        self.v.visit_newtype_struct(Bounded { de, budget })
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<V::Value, A::Error> {
        self.v.visit_seq(Seq {
            seq,
            budget: self.budget,
            charged: self.seq,
            prepaid: 0,
            per: 0,
        })
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<V::Value, A::Error> {
        self.v.visit_map(Map {
            map,
            budget: self.budget,
        })
    }

    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<V::Value, A::Error> {
        self.v.visit_enum(Enum {
            data,
            budget: self.budget,
        })
    }
}

/// A charged sequence pays for all its announced elements at the first one, before the
/// visitor's preallocation is filled; `prepaid` elements of `per` bytes are left.
struct Seq<'b, A> {
    seq: A,
    budget: &'b Budget,
    charged: bool,
    prepaid: usize,
    per: usize,
}

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for Seq<'_, A> {
    type Error = A::Error;

    fn next_element_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<Option<S::Value>, A::Error> {
        if self.charged {
            let size = size_of::<S::Value>();
            if self.prepaid == 0 {
                // postcard gives no hint for a length beyond the bytes left: pay one at a time.
                let n = self.seq.size_hint().unwrap_or(1);
                if n > 0 {
                    let bytes = n.saturating_mul(size).saturating_add(ALLOC_OVERHEAD);
                    self.budget.charge(bytes)?;
                    (self.prepaid, self.per) = (n, size);
                }
            } else if size > self.per {
                self.budget.charge(size - self.per)?;
            }
            self.prepaid = self.prepaid.saturating_sub(1);
        }
        self.seq.next_element_seed(Seed {
            seed,
            budget: self.budget,
        })
    }

    fn size_hint(&self) -> Option<usize> {
        self.seq.size_hint()
    }
}

struct Map<'b, A> {
    map: A,
    budget: &'b Budget,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for Map<'_, A> {
    type Error = A::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, A::Error> {
        // Map nodes hold entries apart: each pays its own allocation overhead.
        self.budget
            .charge(size_of::<K::Value>().saturating_add(ALLOC_OVERHEAD))?;
        self.map.next_key_seed(Seed {
            seed,
            budget: self.budget,
        })
    }

    fn next_value_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<S::Value, A::Error> {
        self.budget.charge(size_of::<S::Value>())?;
        self.map.next_value_seed(Seed {
            seed,
            budget: self.budget,
        })
    }

    fn size_hint(&self) -> Option<usize> {
        self.map.size_hint()
    }
}

struct Enum<'b, A> {
    data: A,
    budget: &'b Budget,
}

impl<'de, 'b, A: EnumAccess<'de>> EnumAccess<'de> for Enum<'b, A> {
    type Error = A::Error;
    type Variant = Variant<'b, A::Variant>;

    fn variant_seed<S: DeserializeSeed<'de>>(
        self,
        seed: S,
    ) -> Result<(S::Value, Self::Variant), A::Error> {
        let budget = self.budget;
        let (value, variant) = self.data.variant_seed(Seed { seed, budget })?;
        Ok((value, Variant { variant, budget }))
    }
}

struct Variant<'b, A> {
    variant: A,
    budget: &'b Budget,
}

impl<'de, A: VariantAccess<'de>> VariantAccess<'de> for Variant<'_, A> {
    type Error = A::Error;

    fn unit_variant(self) -> Result<(), A::Error> {
        self.variant.unit_variant()
    }

    fn newtype_variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<S::Value, A::Error> {
        let budget = self.budget;
        self.variant.newtype_variant_seed(Seed { seed, budget })
    }

    fn tuple_variant<V: Visitor<'de>>(self, len: usize, v: V) -> Result<V::Value, A::Error> {
        let v = Visit {
            v,
            budget: self.budget,
            seq: false,
        };
        self.variant.tuple_variant(len, v)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, A::Error> {
        let v = Visit {
            v,
            budget: self.budget,
            seq: false,
        };
        self.variant.struct_variant(fields, v)
    }
}

struct Seed<'b, S> {
    seed: S,
    budget: &'b Budget,
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Seed<'_, S> {
    type Value = S::Value;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<S::Value, D::Error> {
        self.seed.deserialize(Bounded {
            de,
            budget: self.budget,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn charged<T: de::DeserializeOwned + serde::Serialize + PartialEq + fmt::Debug>(
        v: &T,
    ) -> usize {
        let bytes = postcard::to_allocvec(v).unwrap();
        let (got, rest, used) = take_from_bytes::<T>(&bytes, usize::MAX).unwrap();
        assert_eq!(&got, v);
        assert!(rest.is_empty());
        used
    }

    #[test]
    fn decodes_as_postcard_does() {
        #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
        enum E {
            A,
            B(Vec<u8>),
            C(u8, Vec<u16>),
            D { x: Option<Vec<u32>> },
        }
        let v = (
            vec![
                E::A,
                E::B(vec![1, 2]),
                E::C(3, vec![4]),
                E::D { x: Some(vec![5]) },
            ],
            BTreeMap::from([(1u8, String::from("ab"))]),
            [7u64; 3],
            Some(vec![vec![0u8; 3]; 2]),
        );
        charged(&v);
        let bytes = postcard::to_allocvec(&v).unwrap();
        let (_, rest, _) = take_from_bytes::<(u8, u8)>(&bytes, usize::MAX).unwrap();
        assert_eq!(rest, &bytes[2..]);
    }

    /// A vector pays `n * size_of::<T>()` plus one allocation; tuples and struct fields are
    /// inline in their parent and pay nothing.
    #[test]
    fn charges_the_in_memory_size() {
        let top = size_of::<Vec<Vec<u64>>>();
        assert_eq!(charged(&Vec::<Vec<u64>>::new()), top);
        let one = 3 * size_of::<Vec<u64>>() + ALLOC_OVERHEAD;
        assert_eq!(charged(&vec![Vec::<u64>::new(); 3]), top + one);
        let two = one + 2 * (5 * 8 + ALLOC_OVERHEAD);
        assert_eq!(
            charged(&vec![vec![1u64; 5], vec![], vec![2u64; 5]]),
            top + two
        );
        let tuple = size_of::<(u64, [u8; 4])>();
        assert_eq!(charged(&(1u64, [2u8; 4])), tuple);
    }

    #[test]
    fn refuses_over_budget_before_building() {
        let v = vec![Vec::<u64>::new(); 1000];
        let bytes = postcard::to_allocvec(&v).unwrap();
        let need = charged(&v);
        assert!(take_from_bytes::<Vec<Vec<u64>>>(&bytes, need).is_ok());
        assert!(matches!(
            take_from_bytes::<Vec<Vec<u64>>>(&bytes, need - 1),
            Err(BoundedError::Budget)
        ));
        // A length announced beyond the bytes left is paid one element at a time.
        let mut short = bytes.clone();
        short.truncate(10);
        assert!(matches!(
            take_from_bytes::<Vec<Vec<u64>>>(&short, usize::MAX),
            Err(BoundedError::Postcard(_))
        ));
        assert!(matches!(
            take_from_bytes::<Vec<Vec<u64>>>(&short, 200),
            Err(BoundedError::Budget)
        ));
    }
}
