export function createDocumentController({ documentService, guestService }) {
  return {
    async upload(req, res) {
      let ownerType;
      let ownerId;

      if (req.auth.type === 'user') {
        ownerType = 'user';
        ownerId = req.auth.user.id;
      } else {
        const guest = guestService.getOrCreateGuest(req, res);
        ownerType = 'guest';
        ownerId = guest.guest_id;
      }

      const document = await documentService.uploadDocument({
        file: req.file,
        ownerType,
        ownerId,
        ipHash: req.ipHash,
        requestId: req.requestId,
      });

      const guestStatus =
        ownerType === 'guest' ? guestService.checkGuestStatus(ownerId, req.ipHash) : null;

      res.status(201).json({
        document,
        guestStatus,
      });
    },

    list(req, res) {
      if (req.auth.type === 'guest') {
        if (!req.auth.guestId) {
          return res.json({ documents: [] });
        }
        const documents = documentService.listDocuments('guest', req.auth.guestId, req.validated.query);
        return res.json({ documents });
      }
      const documents = documentService.listDocuments('user', req.auth.user.id, req.validated.query);
      return res.json({ documents });
    },

    getOne(req, res) {
      const ownerType = req.auth.type;
      const ownerId = req.auth.type === 'user' ? req.auth.user.id : req.auth.guestId;
      if (!ownerId) {
        return res.status(404).json({ error: { code: 'DOCUMENT_NOT_FOUND', message: 'Document not found.' } });
      }
      const doc = documentService.getOwnedDocument(req.validated.params.id, ownerType, ownerId);
      return res.json({ document: documentService.serializeDocument(doc) });
    },

    remove(req, res) {
      const ownerType = req.auth.type;
      const ownerId = req.auth.type === 'user' ? req.auth.user.id : req.auth.guestId;
      if (!ownerId) {
        return res.status(404).json({ error: { code: 'DOCUMENT_NOT_FOUND', message: 'Document not found.' } });
      }
      const result = documentService.deleteDocument({
        documentId: req.validated.params.id,
        ownerType,
        ownerId,
        ipHash: req.ipHash,
        requestId: req.requestId,
      });
      return res.json(result);
    },
  };
}
