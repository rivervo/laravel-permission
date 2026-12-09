use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.id();
            table.string("email");
            table.string("password").nullable();
            table.remember_token();
        })
        .await?;

    tx.schema()
        .create("admins", |table| {
            table.id();
            table.string("email");
            table.string("password").nullable();
            table.remember_token();
        })
        .await?;

    tx.schema()
        .create("teams", |table| {
            table.id();
            table.string("name");
        })
        .await
}
