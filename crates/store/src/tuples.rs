//! Postgres-backed relationship tuple store, scoped to one tenant.

use oauthz_authz::{ObjectRef, StoreError as AuthzStoreError, SubjectRef, Tuple, TupleStore};
use oauthz_zid::TenantId;
use sqlx::{PgConnection, PgPool};

#[derive(Clone)]
pub struct PgTupleStore {
    pool: PgPool,
    tenant_id: String,
}

impl PgTupleStore {
    pub fn new(pool: PgPool, tenant_id: TenantId) -> Self {
        Self {
            pool,
            tenant_id: tenant_id.to_string(),
        }
    }
}

fn err(e: sqlx::Error) -> AuthzStoreError {
    AuthzStoreError(e.to_string())
}

fn subject_from(t: String, id: String, rel: String) -> SubjectRef {
    SubjectRef {
        object: ObjectRef::new(t, id),
        relation: (!rel.is_empty()).then_some(rel),
    }
}

impl TupleStore for PgTupleStore {
    async fn read(
        &self,
        object: &ObjectRef,
        relation: &str,
    ) -> Result<Vec<SubjectRef>, AuthzStoreError> {
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT subject_type, subject_id, subject_relation FROM relation_tuples
              WHERE tenant_id = $1 AND object_type = $2 AND object_id = $3 AND relation = $4",
        )
        .bind(&self.tenant_id)
        .bind(&object.object_type)
        .bind(&object.id)
        .bind(relation)
        .fetch_all(&self.pool)
        .await
        .map_err(err)?;
        Ok(rows
            .into_iter()
            .map(|(t, i, r)| subject_from(t, i, r))
            .collect())
    }

    async fn objects_of_type(&self, object_type: &str) -> Result<Vec<ObjectRef>, AuthzStoreError> {
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT DISTINCT object_id FROM relation_tuples WHERE tenant_id = $1 AND object_type = $2 ORDER BY 1",
        )
        .bind(&self.tenant_id)
        .bind(object_type)
        .fetch_all(&self.pool)
        .await
        .map_err(err)?;
        Ok(rows
            .into_iter()
            .map(|(id,)| ObjectRef::new(object_type, id))
            .collect())
    }

    async fn write(&self, writes: &[Tuple], deletes: &[Tuple]) -> Result<(), AuthzStoreError> {
        let mut tx = self.pool.begin().await.map_err(err)?;
        write_tuples(&mut tx, &self.tenant_id, writes, deletes)
            .await
            .map_err(err)?;
        tx.commit().await.map_err(err)
    }
}

/// Writes tuples on an existing connection/transaction (e.g. an
/// [`crate::AuditedTx`]). Callers must validate tuples against the schema.
pub async fn write_tuples(
    conn: &mut PgConnection,
    tenant_id: &str,
    writes: &[Tuple],
    deletes: &[Tuple],
) -> Result<(), sqlx::Error> {
    for t in deletes {
        sqlx::query(
            "DELETE FROM relation_tuples
              WHERE tenant_id = $1 AND object_type = $2 AND object_id = $3 AND relation = $4
                AND subject_type = $5 AND subject_id = $6 AND subject_relation = $7",
        )
        .bind(tenant_id)
        .bind(&t.object.object_type)
        .bind(&t.object.id)
        .bind(&t.relation)
        .bind(&t.subject.object.object_type)
        .bind(&t.subject.object.id)
        .bind(t.subject.relation.as_deref().unwrap_or(""))
        .execute(&mut *conn)
        .await?;
    }
    for t in writes {
        sqlx::query(
            "INSERT INTO relation_tuples
                (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_relation)
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
        )
        .bind(tenant_id)
        .bind(&t.object.object_type)
        .bind(&t.object.id)
        .bind(&t.relation)
        .bind(&t.subject.object.object_type)
        .bind(&t.subject.object.id)
        .bind(t.subject.relation.as_deref().unwrap_or(""))
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Removes every tuple whose object or subject is one of `ids` (an entity
/// was deleted).
pub async fn delete_object(conn: &mut PgConnection, tenant_id: &str, id: &str) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query("DELETE FROM relation_tuples WHERE tenant_id = $1 AND (object_id = $2 OR subject_id = $2)")
        .bind(tenant_id)
        .bind(id)
        .execute(conn)
        .await?
        .rows_affected())
}
