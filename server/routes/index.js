// Admin routes: Strapi requires an admin JWT for them. The controller then checks
// the admin's content-manager permissions for each content type and document.
export default [
  {
    method: 'POST',
    path: '/bulk-update',
    handler: 'bulk-editor.bulkUpdate',
    config: {
      policies: ['admin::isAuthenticatedAdmin'],
    },
  },
  {
    method: 'POST',
    path: '/get-populated',
    handler: 'bulk-editor.getPopulated',
    config: {
      policies: ['admin::isAuthenticatedAdmin'],
    },
  },
];
