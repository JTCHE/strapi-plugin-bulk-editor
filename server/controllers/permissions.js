// Content-manager permission checks, the same ones the admin edit view uses.

const contentManager = () => strapi.plugin('content-manager');

export const isContentType = (model) => typeof model === 'string' && Boolean(strapi.contentType(model));

export const isDocumentId = (value) => typeof value === 'string' && value.length > 0;

export const createChecker = (ctx, model) =>
  contentManager().service('permission-checker').create({ userAbility: ctx.state.userAbility, model });

// Load the draft of a document with the fields that permission conditions need
// (for example createdBy), as the content manager does before it checks one document.
export const findDraftForAction = async (checker, model, documentId, action) => {
  const permissionQuery = await checker.sanitizedQuery[action]({});
  const populate = await contentManager().service('populate-builder')(model).populateFromQuery(permissionQuery).build();
  return strapi.documents(model).findOne({ documentId, populate, status: 'draft' });
};
