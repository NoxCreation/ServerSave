//! Commands of the database browser. The assistant has no access to them.
use serversave_core::{
    data::{Answer, Data, Details, Edit, Grid, Mark, Object, View},
    error::Result,
};
use std::sync::Arc;
use tauri::State;

type Db<'a> = State<'a, Arc<Data>>;

#[tauri::command]
pub async fn data_objects(data: Db<'_>, id: String) -> Result<Vec<Object>> {
    data.objects(&id).await
}

#[tauri::command]
pub async fn data_describe(data: Db<'_>, id: String, schema: String, name: String) -> Result<Details> {
    data.describe(&id, &schema, &name).await
}

#[tauri::command]
pub async fn data_rows(data: Db<'_>, id: String, schema: String, name: String, view: View) -> Result<Grid> {
    data.rows(&id, &schema, &name, &view).await
}

#[tauri::command]
pub async fn data_count(data: Db<'_>, id: String, schema: String, name: String, view: View) -> Result<Option<i64>> {
    data.count(&id, &schema, &name, &view).await
}

#[tauri::command]
pub async fn data_cell(
    data: Db<'_>,
    id: String,
    schema: String,
    name: String,
    mark: Mark,
    column: String,
) -> Result<Option<String>> {
    data.cell(&id, &schema, &name, &mark, &column).await
}

/// Tells whether a copy starts because of it.
#[tauri::command]
pub async fn data_change(data: Db<'_>, id: String, schema: String, name: String, edits: Vec<Edit>) -> Result<bool> {
    data.change(&id, &schema, &name, &edits).await
}

#[tauri::command]
pub async fn data_query(data: Db<'_>, id: String, sql: String, write: bool) -> Result<Answer> {
    data.query(&id, &sql, write).await
}

#[tauri::command]
pub async fn data_cancel(data: Db<'_>, id: String) -> Result<()> {
    data.cancel(&id).await
}

/// Rows of a restore point.
#[tauri::command]
pub async fn data_saved(data: Db<'_>, id: String, snapshot: String, table: String, skip: usize) -> Result<Grid> {
    data.saved(&id, snapshot, table, skip).await
}
