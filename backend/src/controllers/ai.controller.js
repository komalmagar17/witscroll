export function createAiController({ aiRouter }) {
  return {
    status(_req, res) {
      res.json(aiRouter.getPublicStatus());
    },

    listKeys(_req, res) {
      res.json({ keys: aiRouter.listAdminKeys() });
    },

    async addKey(req, res) {
      const created = await aiRouter.addEncryptedKey({
        ...req.validated.body,
        createdBy: req.auth.user.id,
      });
      res.status(201).json({ key: created });
    },

    deleteKey(req, res) {
      const result = aiRouter.deleteAdminKey(req.validated.params.id);
      res.json(result);
    },
  };
}
