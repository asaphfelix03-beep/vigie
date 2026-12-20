//! Moteur de Vigie : dit si un fichier vient d'être chiffré, et si un programme est en train
//! d'en chiffrer d'autres.
//!
//! Les fichiers analysés ne sont pas fiables : lectures bornées, aucun `unsafe`, et une erreur
//! d'analyse n'arrête jamais la surveillance.

pub mod archive;
pub mod engine;
pub mod format;
pub mod profile;
pub mod rules;
pub mod sampling;
pub mod source;
pub mod stats;
pub mod structure;
