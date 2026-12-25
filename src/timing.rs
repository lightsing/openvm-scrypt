//! Optional wall-clock breakdown for the two phases of OpenVM proving.
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex},
    time::Instant,
};
use tracing::{
    Subscriber,
    span::{Attributes, Id},
};
use tracing_subscriber::{
    Layer,
    filter::filter_fn,
    layer::{Context, SubscriberExt},
    registry::LookupSpan,
};

#[derive(Clone, Default)]
pub struct Times(Arc<Mutex<Vec<(&'static str, f64)>>>);
impl Times {
    pub fn listen() -> crate::Result<Self> {
        let layer = Self::default();
        let trace = layer.clone().with_filter(filter_fn(|m| {
            m.is_span() && matches!(m.name(), "app_prove" | "prove_segment" | "agg_layer")
        }));
        tracing::subscriber::set_global_default(tracing_subscriber::registry().with(trace))?;
        Ok(layer)
    }
    pub fn take(&self) -> Value {
        let data = std::mem::take(&mut *self.0.lock().unwrap());
        let phase = |name: &str| {
            data.iter()
                .filter_map(|(k, t)| (*k == name).then_some(*t))
                .collect::<Vec<_>>()
        };
        json!({"app":phase("app_prove"),"aggregate":phase("agg_layer"),"segments":phase("prove_segment")})
    }
}
impl<S> Layer<S> for Times
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, _: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        ctx.span(id)
            .unwrap()
            .extensions_mut()
            .insert(Instant::now());
    }
    fn on_close(&self, id: Id, ctx: Context<'_, S>) {
        let span = ctx.span(&id).unwrap();
        let secs = span
            .extensions()
            .get::<Instant>()
            .unwrap()
            .elapsed()
            .as_secs_f64();
        let name = span.name();
        eprintln!("{name} {secs:.3}s");
        self.0.lock().unwrap().push((name, secs));
    }
}
