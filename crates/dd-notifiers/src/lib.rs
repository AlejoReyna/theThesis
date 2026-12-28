#![forbid(unsafe_code)]

pub mod composite;
pub mod console;
pub mod telegram;

pub use composite::CompositeNotifier;
pub use console::ConsoleNotifier;
pub use telegram::{
    parse_callback_data, TelegramCallbackAction, TelegramConfig, TelegramNotifier,
};
